"""The exceptions of zmux. The native layer raises them by name; each sits
under `ZmuxError` and, where one fits, under the built-in exception that
asyncio and the standard library raise for the same condition."""

from __future__ import annotations

import asyncio
import builtins
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from ._types import CandidateResult, DatagramDrop, ErrorKind

__all__ = [
    "ApplicationClosedError",
    "BootstrapError",
    "CapacityChangeError",
    "CarrierCacheError",
    "CarrierCacheFormatError",
    "CarrierCacheLimitError",
    "CarrierCacheValueError",
    "ConnectError",
    "ConnectionRefusedError",
    "CredentialsFailedError",
    "DatagramBlockedError",
    "DatagramDroppedError",
    "DatagramError",
    "DatagramTooLargeError",
    "DeadlineExceededError",
    "DuplicateUndecidedError",
    "ExportError",
    "GoingAwayError",
    "HandshakeTimeoutError",
    "IdleTimeoutError",
    "IncompleteReadError",
    "InvalidArgumentError",
    "JoinEvictedError",
    "JoinPendingError",
    "JoinRefusedError",
    "JoinSecretSetError",
    "LimitExceededError",
    "ListenerClosedError",
    "MalformedPacketError",
    "MemoryBudgetError",
    "NoExporterError",
    "NoReplyError",
    "NoRunningLoopError",
    "NotEstablishedError",
    "NotNegotiatedError",
    "PacketError",
    "PacketTooLargeError",
    "PipeAbortedError",
    "PipeDirectionError",
    "PipeError",
    "PipeGoneError",
    "PipeNotHeldError",
    "PipeUsedError",
    "PipesLostError",
    "PreambleTooLargeError",
    "RedirectError",
    "RefusalError",
    "ResumeFailedError",
    "ResumeTimeoutError",
    "SecureCarrierError",
    "SessionClosedError",
    "SessionControllerError",
    "SessionPolicyError",
    "SpliceCommandError",
    "StreamBusyError",
    "StreamClosedError",
    "StreamError",
    "StreamRejectedError",
    "StreamResetError",
    "StreamStoppedError",
    "TakeoverReturnedError",
    "TransportClosedError",
    "VerifyRejectedError",
    "VerifyUnavailableError",
    "ZmuxError",
]


class ZmuxError(Exception):
    """Base of every zmux error. `kind` names the native error, `retryable`
    tells whether the operation may succeed if repeated (a rejected or going
    away stream), and `code` is the
    application or transport error code where one applies."""

    kind: ErrorKind | str = ""
    retryable: bool = False
    code: int | None = None


class InvalidArgumentError(ZmuxError, ValueError):
    """A value the caller passed cannot be used: an invalid configuration or
    option, an oversized or malformed preamble."""


class SpliceCommandError(ZmuxError, ValueError):
    """A splice direction refused a control command."""

    reason: Literal[
        "closed",
        "invalid_parameter",
        "splice_budget",
        "paused",
        "cancelled",
        "stale_pause",
    ]
    """Why the direction refused the command."""

    def __init__(
        self,
        reason: Literal[
            "closed",
            "invalid_parameter",
            "splice_budget",
            "paused",
            "cancelled",
            "stale_pause",
        ],
        message: str,
    ) -> None:
        super().__init__(message)
        self.reason = reason


class DeadlineExceededError(ZmuxError, TimeoutError):
    """A bound the library applies expired, such as `Config.timeouts.join_timeout` for
    `Session.add_pipe`; the object stays usable. It is never the end of a
    session: a caller's own `asyncio.timeout` raises its own `TimeoutError`."""

    reason: str | None = None
    """Terminal Join attempt reason, when this timeout ended an attempt."""


class NoRunningLoopError(ZmuxError, RuntimeError):
    """The call needs a running asyncio event loop."""


class PipeUsedError(ZmuxError):
    """The pipe input was given to a session or a listener already."""


class TakeoverReturnedError(ZmuxError):
    """`Takeover.detach` after the listener's fallback returned without
    detaching it: what the adapter held of the carrier is closed."""


class ConnectError(ZmuxError, ConnectionError):
    """Establishing a carrier or a session failed. When the carrier's I/O
    failed, `__cause__` is the exception of its error: the carrier's own one
    (as `RedirectError`) or a built-in `OSError`."""


class RedirectError(ConnectError):
    """A redirect that the carrier did not follow: to another host, past the
    bound, or one it may not repeat its request for. A session that lost its
    carrier to one has it in the chain of `__cause__`."""

    status: int = 0
    """The redirect's status."""
    location: str = ""
    """Its `Location` field as it came, empty when it had none."""
    reason: str = ""
    """Why it was not followed."""


class NoReplyError(ConnectError):
    """The secure carrier failed before receiving message 2. `__cause__`
    is the transport exception, an `EOFError`, or a `TimeoutError`."""


class SessionClosedError(ZmuxError, ConnectionError):
    """The session ended. `reason` and `remote` are set for application and
    transport closes; the subclasses name the kind of end."""

    reason: bytes | None = None
    remote: bool | None = None


class DrainIncompleteError(SessionClosedError):
    """Shutdown ended with reliable output still pending."""


class ApplicationClosedError(SessionClosedError):
    """Closed or aborted by either application."""


class TransportClosedError(SessionClosedError):
    """A protocol error ended the session. `frame_type` identifies the frame
    involved, and `details` contains the diagnostic key/value pairs."""

    frame_type: int = 0
    details: tuple[tuple[str, int], ...] = ()


class ConnectionRefusedError(TransportClosedError, builtins.ConnectionRefusedError):
    """The listener refused a new session. For drain and shutdown,
    `reason` carries the listener's reason bytes."""


class IdleTimeoutError(SessionClosedError):
    """The idle timer ended the session."""


class HandshakeTimeoutError(SessionClosedError):
    """No peer parameters arrived in time."""


class ResumeTimeoutError(SessionClosedError):
    """The resume grace period expired; `__cause__` is the last pipe's
    failure, whose own `__cause__` is the carrier's error if it had one."""


class PipesLostError(SessionClosedError):
    """Every pipe in a direction was lost without resume; `__cause__` is the
    last pipe's failure, whose own `__cause__` is the carrier's error if it
    had one."""


class ResumeFailedError(SessionClosedError):
    """Resume could not continue safely: the data in flight is in an
    unknown state."""


class StreamError(ZmuxError):
    """A stream operation failed."""


class BorrowLimitError(StreamError):
    """The session cannot lend another receive chunk. A copying read can still consume it."""


class StreamResetError(StreamError, ConnectionError):
    """The peer reset the stream. `code` is its error code and
    `reliable_size` is the length of the reliable prefix."""

    reliable_size: int = 0


class StreamStoppedError(StreamError, ConnectionError):
    """The peer stopped reading the stream; `code` is its error code."""


class IncompleteReadError(StreamError, asyncio.IncompleteReadError):
    """The stream finished before the requested bytes arrived: `partial`
    holds the bytes read, `expected` the count asked for. It is the one
    `asyncio.IncompleteReadError` of this library, also raised by
    `StreamPairReader`."""


class LimitExceededError(StreamError):
    """The stream is longer than the read limit."""


class StreamRejectedError(StreamError):
    """The peer rejected the stream before processing it (retryable)."""


class GoingAwayError(StreamError):
    """The stream was opened after a GOAWAY or not taken before it
    (retryable)."""


class StreamClosedError(StreamError):
    """The stream direction was closed by this endpoint already: finished,
    reset, stopped or taken by another call."""


class StreamBusyError(StreamError):
    """Another operation on the stream part is in progress; a part takes one
    operation at a time."""


class PreambleTooLargeError(ZmuxError, ValueError):
    """A stream's preamble is larger than the limit known, `max`: the
    peer's Maximum Preamble Size (before its parameters the remembered one
    or 1024 bytes), at most 4096 and the carrier record floor less 32
    (8160)."""

    max: int = 0


class DuplicateUndecidedError(ZmuxError, ValueError):
    """`resolve_duplicate` could not decide between the two sessions: the
    dialers are the same and no identity was given for the tie. An argument
    error, which the caller can mend by passing `local_identity` and
    `peer_identity`."""


class SecureCarrierError(ZmuxError):
    """The secure carrier failed. `kind` names the failure: the secure
    carrier's error class as a string, for example `"random_failed"` when the
    operating system's random source failed, which `StaticKey.generate`
    reports. A class is not on the wire, so `code` is `None`."""


class CredentialsFailedError(SecureCarrierError):
    """The peer failed credential verification. `kind` is
    `"credentials_failed"`. `reason` gives the specific local failure when
    available. `__cause__` carries the underlying error when available.
    Client establishment preserves the original Python verifier exception.
    Listener refusals carry the verifier error category and message from Rust."""

    kind = "credentials_failed"

    # "verifier", "proof", or "pq_auth_required" when supplied by the handshake.
    reason: str | None = None


class NotNegotiatedError(ZmuxError):
    """The peer did not negotiate what the operation needs: multipath (a pipe
    hold needs it), or a preamble or priority extension it does not speak."""


class NotEstablishedError(ZmuxError):
    """The session is not established yet."""


class DatagramError(ZmuxError):
    """Sending a datagram failed."""


class DatagramDroppedError(DatagramError):
    """The sender dropped an original datagram."""

    reason: DatagramDrop | str
    """Why the sender dropped the datagram."""


class MemoryBudgetError(ZmuxError, MemoryError):
    """The configured memory budget could not fund the operation."""

    permanent: bool = True
    """Whether progress alone cannot fund the minimum unit at this limit."""


class DatagramTooLargeError(DatagramError, ValueError):
    """The payload exceeds the negotiated datagram bound."""

    max: int
    """Maximum application payload in bytes for this send."""


class DatagramBlockedError(DatagramError):
    """The stream has no identifier yet and the peer's stream limit allows
    none now: its datagram was refused and the stream stays unopened. A
    datagram sent once the stream is opened may pass."""


class PacketError(ZmuxError):
    """A packet stream operation failed. A Context ID out of range is an
    `InvalidArgumentError`, `SendPolicy.DATAGRAM_ONLY` without datagrams a
    `NotNegotiatedError`, and a failure of the stream or its datagram the
    error of that stream or datagram."""


class PacketTooLargeError(PacketError, ValueError):
    """The payload is larger than `max`: the stream's packet bound or, for
    `SendPolicy.DATAGRAM_ONLY`, the stream's largest datagram now."""

    max: int = 0


class MalformedPacketError(PacketError):
    """The peer's bytes were malformed (a capsule above the bound, or the
    stream ended inside one): the stream was reset and stopped with
    `ZMUX_PACKET_ERROR`, its `code`, and later receives fail the same way."""


class ListenerClosedError(ZmuxError):
    """The listener was closed."""


class PipeError(ZmuxError):
    """A pipe operation failed. When the pipe's carrier failed with an error,
    `__cause__` is that error's exception, as for `ConnectError`."""

    reason: str | None = None
    """Terminal Join attempt reason, when a prepared attachment failed."""


class JoinPendingError(PipeError):
    """The session has no join keys yet: the message names what is
    missing."""


class JoinEvictedError(PipeError):
    """A newer join displaced this pending join."""


class JoinRefusedError(PipeError):
    """The peer refused the join; the join backoff started."""


class JoinSecretSetError(PipeError):
    """The deferred pre-shared key was given already."""


class PipeGoneError(PipeError):
    """No such pipe: it was retired."""


class PipeDirectionError(PipeError):
    """The pipe has no send direction: `Pipe.wait_first_rtt()` of a
    receive-only attachment."""


class PipeNotHeldError(PipeError):
    """This end's hold of the pipe is not set, or was released while
    `Pipe.wait_held()` waited."""


class PipeAbortedError(PipeGoneError):
    """This endpoint removed the pipe abruptly (`Pipe.abort()`, a resource
    limit, or room made for a new join): how the pipe's `wait_closed()`
    reports its end."""


class ExportError(ZmuxError):
    """Exporting keying material gave no value."""


class NoExporterError(ExportError):
    """The session has no exporter."""


class VerifyRejectedError(ZmuxError):
    """A verifier or gate does not accept the peer: it counts for the
    reject policy."""


class RefusalError(VerifyRejectedError):
    """A refusal of a new session with an application close, raised by a
    secure server's `Gate.commit` or `ListenerConfig(session_config=...)`. The
    peer is always told its code and reason."""

    code: int = 0
    """Application error code."""
    reason: str
    """Reason sent to the peer, truncated by Rust at a UTF-8 boundary."""

    def __init__(self, code: int, *, reason: str = "") -> None:
        """Creates a refusal with a 62-bit application error code and UTF-8
        reason text. A non-string reason raises `TypeError`. An unpaired
        surrogate raises `UnicodeEncodeError`."""
        if type(code) is not int or not 0 <= code < 2**62:
            raise ValueError("code must be an integer in [0, 2**62)")
        if not isinstance(reason, str):
            raise TypeError("reason must be a string")
        str.encode(reason, "utf-8")
        super().__init__(reason)
        self.code = code
        self.reason = reason


class VerifyUnavailableError(ZmuxError):
    """A verifier or gate could not decide now, no fault of the peer."""


class SessionControllerError(ZmuxError):
    """The session controller could not apply an operation."""


class SessionPolicyError(ZmuxError):
    """The session's capacity or Join authorization policy could not be updated."""


class CapacityChangeError(PipeError):
    """A capacity transaction could not advance."""


class CarrierCacheError(ValueError):
    """A history snapshot or carrier observation could not be applied."""


class CarrierCacheFormatError(CarrierCacheError):
    """The snapshot has malformed JSON or mismatched field types."""


class CarrierCacheLimitError(CarrierCacheError):
    """The snapshot exceeds the cache's `import_byte_limit` or `import_limit`."""


class CarrierCacheValueError(CarrierCacheError):
    """The snapshot or sequenced observation contains an invalid value."""


class BootstrapError(SessionControllerError):
    """No candidate of a carrier choice was usable: `results` lists every
    try in order."""

    def __init__(self, message: str, results: Any = ()) -> None:
        super().__init__(message)
        self.results: tuple[CandidateResult, ...] = tuple(results)


for _cls in list(globals().values()):
    if _cls is SessionControllerError or (
        isinstance(_cls, type) and issubclass(_cls, CarrierCacheError)
    ):
        _cls.__module__ = "zmux.control"
    elif isinstance(_cls, type) and issubclass(_cls, ZmuxError):
        _cls.__module__ = "zmux"
del _cls
