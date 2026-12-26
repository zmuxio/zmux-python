"""Typed values exchanged with the native layer. Plain data; no protocol logic."""

from __future__ import annotations

import copy
import dataclasses
import enum
import logging
import math
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import KW_ONLY, dataclass, field
from datetime import timedelta
from types import MappingProxyType
from typing import (
    TYPE_CHECKING,
    Any,
    ClassVar,
    Final,
    Literal,
    NamedTuple,
    NewType,
    NotRequired,
    Protocol,
    TypedDict,
    Unpack,
    runtime_checkable,
)

from . import _zmux
from ._errors import (
    CredentialsFailedError,
    InvalidArgumentError,
    RefusalError,
    VerifyRejectedError,
    VerifyUnavailableError,
)

if TYPE_CHECKING:
    from ._zmux import (
        Admission,
        CarrierInfo,
        PipeHint,
        PipeIo,
        RecvStream,
        SecureServer,
        SendStream,
        ShapingBundle,
        Takeover,
        SpliceDecision,
        SpliceUnit,
    )


class _Enum(enum.StrEnum):
    """Base of the string enums: members compare equal to their wire text."""


def _enum_of[E: _Enum](cls: type[E], value: str) -> E | str:
    """`cls(value)`, or `value` itself when it names no member (a value a
    newer peer or native layer may send)."""
    try:
        return cls(value)
    except ValueError:
        return value


class _Setting(enum.Enum):
    """A setting of a field that is not a value of its range."""

    AUTO = "auto"
    STAGED = "staged"
    INHERIT = "inherit"
    CLEAR = "clear"

    def __repr__(self) -> str:
        return f"zmux.{self.name}"


AUTO: Final = _Setting.AUTO
"""The automatic setting: an automatic cap, a derived value, or a local
setting that follows the peer's request; the default where a field has
it."""
STAGED: Final = _Setting.STAGED
"""Staged unidirectional stream credit (`Config.max_incoming_uni_streams`,
the default)."""
INHERIT: Final = _Setting.INHERIT
"""A pipe or pool setting that follows the session's (the default of
those fields)."""
CLEAR: Final = _Setting.CLEAR
"""`Pipe.update`: clears a field to what it is when never set."""

Auto = Literal[_Setting.AUTO]
"""The type of `AUTO`."""
Staged = Literal[_Setting.STAGED]
"""The type of `STAGED`."""
Inherit = Literal[_Setting.INHERIT]
"""The type of `INHERIT`."""
Clear = Literal[_Setting.CLEAR]
"""The type of `CLEAR`."""

PipeId = NewType("PipeId", int)
"""The identifier of a pipe, unique for the life of its session (0 for the
bootstrap pipe)."""

SessionId = NewType("SessionId", int)
"""The identifier of a session, unique in the process while it runs and
never reused (`Session.id`, and what a `Tracer` is told). It is not sent."""

_DEFAULTS: Final[dict[str, Any]] = _zmux._config_defaults()


class RecordMode(_Enum):
    """How a pipe's records are protected."""

    SEALED = "sealed"
    BOUND = "bound"
    TRUSTED = "trusted"
    UNMANAGED = "unmanaged"
    """A first pipe outside the secure carrier; no join has this mode."""


class PrefixBinding(_Enum):
    """How a ticket presentation is bound to its carrier."""

    BOUND = "bound"
    """Bind to the carrier's 1-RTT TLS 1.3 or QUIC exporter."""
    ENCRYPTED = "encrypted"
    """Use a bearer ticket on an encrypted carrier."""
    ALLOW_CLEARTEXT = "allow_cleartext"
    """Also allow a bearer ticket as a binary prefix on cleartext carriers."""


class PrefixRejection(_Enum):
    """What the listener does with an invalid or unredeemable ticket."""

    CLOSE = "close"
    STALL = "stall"
    FALLBACK = "fallback"


class PrefixClaim(NamedTuple):
    """The exact transaction a ticket authority must commit or resolve."""

    id: bytes
    nonce: bytes
    commit_id: bytes
    version: int
    schedule: int
    generation: int
    issue_slot: int
    checked_slot: int
    local_slot: int


class PrefixStore(Protocol):
    """A shared, linearizable authority for one ticket admission domain.

    `local_schedule` is synchronous and may be called from a native worker.
    It returns a cached snapshot and a lower bound for the rollback floor.
    The other methods run on the admission's asyncio event loop.
    """

    @property
    def window(self) -> _zmux.PrefixWindow:
        """Immutable clock window of this admission domain."""
        ...

    def local_schedule(self) -> tuple[_zmux.PrefixSchedule, int]:
        """Return the published outer schedule and local floor hint."""
        ...

    def floor(self, attempt: _zmux.PrefixDeadline, /) -> int | Awaitable[int]:
        """Read the authoritative rollback floor."""
        ...

    def lookup(
        self, id: bytes, attempt: _zmux.PrefixDeadline, /
    ) -> _zmux.PrefixTicket | Awaitable[_zmux.PrefixTicket | None] | None:
        """Look up a ticket version without changing authority state."""
        ...

    def claim(
        self, claim: PrefixClaim, attempt: _zmux.PrefixDeadline, /
    ) -> bool | Awaitable[bool]:
        """Check the deadline, effective slot, schedule, generation, ticket and
        replay state atomically. Record the nonce, consume a single-use ticket
        and advance the floor in the same commit when accepting."""
        ...

    def resolve(
        self, claim: PrefixClaim, attempt: _zmux.PrefixDeadline, /
    ) -> bool | Awaitable[bool]:
        """Read the receipt of the original operation; raise if its outcome is unknown."""
        ...


class RejectAction(_Enum):
    """The answer of `ListenerConfig(on_reject=...)`. Neither sends anything."""

    CLOSE = "close"
    STALL = "stall"


class Role(_Enum):
    """The role of an endpoint: `CLIENT` is the initiator (the transport
    client of the bootstrap carrier), `SERVER` the responder, and `AUTO`
    negotiates the two with the peer."""

    CLIENT = "client"
    SERVER = "server"
    AUTO = "auto"


class SessionState(_Enum):
    """The session's lifecycle state."""

    ESTABLISHING = "Establishing"
    ACTIVE = "Active"
    DRAINING = "Draining"
    SUSPENDED = "Suspended"
    CLOSING = "Closing"
    CLOSED = "Closed"


class EarlyDataState(_Enum):
    """What became of a session's early data."""

    NOT_SENT = "NotSent"
    """No early stream data went out."""
    PENDING = "Pending"
    """Sent; the peer's parameters or the carrier's verdict are still due."""
    ACCEPTED = "Accepted"
    """The peer processed it."""
    REJECTED = "Rejected"
    """The carrier rejected it: the data went again once the handshake
    completed."""


class Direction(_Enum):
    """Which directions a pipe carries, seen from this endpoint: `IN` it
    reads, `OUT` it writes, `BIDI` both."""

    IN = "in"
    OUT = "out"
    BIDI = "bidi"


class OutboundState(_Enum):
    """State of a pipe's outbound direction."""

    JOINING = "Joining"
    ACTIVE = "Active"
    SUSPECT = "Suspect"
    DRAINING = "Draining"
    FAILED = "Failed"
    CLOSED = "Closed"


class InboundState(_Enum):
    """State of a pipe's inbound direction."""

    JOINING = "Joining"
    OPEN = "Open"
    ENDED = "Ended"


class PipeHalf(_Enum):
    """A direction of a pipe: the one this endpoint reads or writes."""

    INBOUND = "Inbound"
    OUTBOUND = "Outbound"


class Multipath(_Enum):
    """`Session.info.multipath`: what became of multipath."""

    OFF = "off"
    """This endpoint did not offer it, or the session is not established yet."""
    IN_USE = "in_use"
    """In use: pipes can be added and resumption works when configured."""
    PEER_DECLINED = "peer_declined"
    """The peer did not offer it."""
    JOIN_SECURITY_UNAVAILABLE = "join_security_unavailable"
    """Both endpoints offered it, but no secret source of `pipe_auth` matched:
    the session runs on one pipe."""


class Support(NamedTuple):
    """Support of a protocol extension at each side, a negotiation result."""

    local: bool
    """Announced by this endpoint."""
    peer: bool
    """Announced by the peer."""


class PrioritySource(_Enum):
    """Where a pipe's effective priority comes from."""

    LOCAL = "Local"
    PEER = "Peer"
    DEFAULT = "Default"


class ErrorKind(_Enum):
    """`ZmuxError.kind`: the native error variant. Unknown variants stay plain `str`."""

    DRAIN_INCOMPLETE = "DrainIncomplete"
    APPLICATION_CLOSED = "ApplicationClosed"
    CONNECTION_REFUSED = "ConnectionRefused"
    TRANSPORT_CLOSED = "TransportClosed"
    IDLE_TIMEOUT = "IdleTimeout"
    HANDSHAKE_TIMEOUT = "HandshakeTimeout"
    RESUME_TIMEOUT = "ResumeTimeout"
    RESUME_FAILED = "ResumeFailed"
    PIPES_LOST = "PipesLost"
    JOIN_REFUSED = "JoinRefused"
    JOIN_EVICTED = "JoinEvicted"
    JOIN_TIMEOUT = "JoinTimeout"
    RESET = "Reset"
    STOPPED = "Stopped"
    REJECTED = "Rejected"
    GOING_AWAY = "GoingAway"
    CLOSED_LOCALLY = "ClosedLocally"
    NOT_NEGOTIATED = "NotNegotiated"
    NOT_ESTABLISHED = "NotEstablished"
    BLOCKED = "Blocked"
    BORROW_LIMIT = "BorrowLimit"
    MEMORY_BUDGET = "MemoryBudget"
    DROPPED = "Dropped"
    SEQUENCE_EXHAUSTED = "SequenceExhausted"
    INVALID_OPTIONS = "InvalidOptions"
    TOO_LARGE = "TooLarge"
    INVALID_ARGUMENT = "InvalidArgument"
    CLOSED_STREAM = "ClosedStream"
    DEFERRED = "Deferred"
    UNKNOWN_PIPE = "UnknownPipe"
    FAILED = "Failed"
    CARRIER_LOOP = "CarrierLoop"
    INVALID_CONFIG = "InvalidConfig"
    FINISHED_EARLY = "FinishedEarly"
    TOO_LONG = "TooLong"
    LISTENER_CLOSED = "ListenerClosed"
    IO = "Io"
    JOIN_PENDING = "JoinPending"
    JOIN_SECRET_SET = "JoinSecretSet"
    NO_EXPORTER = "NoExporter"
    RESERVED_LABEL = "ReservedLabel"
    UNAVAILABLE = "Unavailable"
    INVALID_CONTEXT = "InvalidContext"
    MALFORMED = "Malformed"
    REDIRECT = "Redirect"


class TransportErrorCode(enum.IntEnum):
    """The transport error codes of a `SessionClosedError.code` (kind
    `TRANSPORT_CLOSED`): QUIC's and zmux's."""

    NO_ERROR = 0x00
    INTERNAL_ERROR = 0x01
    CONNECTION_REFUSED = 0x02
    FLOW_CONTROL_ERROR = 0x03
    STREAM_LIMIT_ERROR = 0x04
    STREAM_STATE_ERROR = 0x05
    FINAL_SIZE_ERROR = 0x06
    FRAME_ENCODING_ERROR = 0x07
    TRANSPORT_PARAMETER_ERROR = 0x08
    PROTOCOL_VIOLATION = 0x0A
    NO_VIABLE_PATH = 0x10
    """A multipath session lost every pipe in a direction."""
    EXCESSIVE_LOAD = 0x25FF75EF
    ROLE_CONFLICT = 0x277DB2C3
    RESUME_TIMEOUT = 0x0EB87167
    """The resume grace period expired."""
    RESUME_FAILED = 0x0F05F74E
    """A resume could not be completed."""
    PIPE_FAILED = 0x296A5BF5
    PIPE_RESOURCE_LIMIT = 0x0B4FA113
    PIPE_AUTH_FAILED = 0x09613938
    """A join failed authentication; reported locally, never sent."""
    IDLE_TIMEOUT = 0x2736D55C


class ApplicationErrorCode(enum.IntEnum):
    """The application error codes zmux gives a meaning (the block
    0x5a4d0000 to 0x5a4d0fff); any other value below 2**62 is the
    application's own."""

    NO_ERROR = 0x00
    """No error; for a stop, "no more data wanted"."""
    ZMUX_CANCELLED = 0x5A4D0001
    """The endpoint abandoned the stream or session: what leaving an `async
    with` block by an exception sends."""
    ZMUX_REJECTED = 0x5A4D0002
    """The stream was not processed and may be retried."""
    ZMUX_CARRIER_FAILED = 0x5A4D0003
    """The stream carried something that failed; not safe to retry blindly."""
    ZMUX_PACKET_ERROR = 0x5A4D0004
    """The bytes of a packet stream were malformed: a capsule above the
    receiver's bound, or the stream ended inside a capsule."""
    ZMUX_PROXY_GENERAL_FAILURE = 0x5A4D0101
    ZMUX_PROXY_NOT_ALLOWED = 0x5A4D0102
    ZMUX_PROXY_NETWORK_UNREACHABLE = 0x5A4D0103
    ZMUX_PROXY_HOST_UNREACHABLE = 0x5A4D0104
    ZMUX_PROXY_CONNECTION_REFUSED = 0x5A4D0105
    ZMUX_PROXY_TTL_EXPIRED = 0x5A4D0106
    ZMUX_PROXY_COMMAND_NOT_SUPPORTED = 0x5A4D0107
    ZMUX_PROXY_ADDRESS_TYPE_NOT_SUPPORTED = 0x5A4D0108
    ZMUX_PROXY_DNS_FAILURE = 0x5A4D0110
    ZMUX_PROXY_CONNECT_TIMEOUT = 0x5A4D0111


class BiStream(NamedTuple):
    """A bidirectional stream: its two parts (`Session.open_bi`,
    `Session.accept_bi`); it unpacks as `send, recv`."""

    send: SendStream
    recv: RecvStream


class StreamDatagram(NamedTuple):
    """A datagram of a stream (`RecvStream.receive_datagram`): its context ID
    and payload."""

    context: int
    payload: bytes


class _PriorityFields(NamedTuple):
    urgency: int
    incremental: bool = False


class Priority(_PriorityFields):
    """Stream scheduling priority: `urgency` 0 (highest) to 7, `incremental`
    interleaves equal urgencies (default: not incremental, as on the wire). A
    `(urgency, incremental)` tuple is accepted wherever a `Priority` is. There
    is no default priority without a name, so `urgency` is required:
    `LOCAL_DEFAULT` (3, incremental) is the local priority of a new sending
    part, `WIRE_DEFAULT` (3, not incremental) what the wire means when no
    priority was signalled."""

    __slots__ = ()
    LOCAL_DEFAULT: ClassVar[Priority]
    WIRE_DEFAULT: ClassVar[Priority]


Priority.LOCAL_DEFAULT = Priority(3, True)
Priority.WIRE_DEFAULT = Priority(3, False)


class Tlv(NamedTuple):
    """One preamble TLV: a varint `type` and its `value`."""

    type: int
    value: bytes


@dataclass(frozen=True, slots=True)
class Preamble:
    """Metadata the opener attached to a stream: its open info, its
    application TLVs in order, and whether it is a carrier stream
    (PIPE_CARRIER)."""

    info: bytes | None = None
    tlvs: tuple[Tlv, ...] = ()
    pipe_carrier: bool = False


class KeyGroup(enum.IntEnum):
    """The key-exchange group of a join and of the session epochs."""

    X25519 = 1
    X25519_MLKEM768 = 2


@dataclass(frozen=True, slots=True)
class SessionCrypto:
    """An endpoint's Join Suites and key groups, each ascending, holding
    Suite 1 and `KeyGroup.X25519_MLKEM768`, with no zero and no duplicate
    (`Config.security.session_crypto`; the default `SessionCrypto.LOCAL` is every
    Suite and key group of this build)."""

    suites: tuple[int, ...]
    groups: tuple[KeyGroup | int, ...]
    LOCAL: ClassVar[SessionCrypto]


SessionCrypto.LOCAL = SessionCrypto(
    tuple(_DEFAULTS["session_crypto"][0]),
    tuple(KeyGroup(g) for g in _DEFAULTS["session_crypto"][1]),
)


@dataclass(frozen=True, slots=True)
class RejectInfo:
    """A carrier refused during admission: `profile` is 2 for a join and `None`
    when its first bytes named none. `reason` is the local reason, which the peer never
    sees. A secure carrier server's judgement of the client gives `"credentials_failed"`
    (its verifier rejected the client), `"proof"` (a required proof is missing or wrong)
    or `"pq_auth_required"` (the required post-quantum authentication does not hold);
    `"auth"` is for a failed AEAD or Confirm only. A verifier that could not decide
    closes the carrier without an `on_reject` call. Other reasons are an error class of
    the handshake or the refusal's name, for example `"unknown_locator"`.
    `error` carries the credential failure for verifier, proof and PQ refusals,
    or the application refusal for a gate commit. For `"gate_error"` it carries
    the resolver's failure (`VerifyRejectedError` or `VerifyUnavailableError`) or,
    for an unusable resolution (a PSK of the wrong length for the Profile or an
    all-zero static key), a `ValueError` naming which. `"unknown_handle"` and a
    commit that fails without a `RefusalError` carry none."""

    profile: int | None
    record_mode: RecordMode | None
    reason: str
    source: tuple[str, int] | None
    error: (
        CredentialsFailedError
        | RefusalError
        | VerifyRejectedError
        | VerifyUnavailableError
        | ValueError
        | None
    ) = None


@dataclass(frozen=True, kw_only=True)
class RecordPolicy:
    """How a joiner chooses the record mode of a pipe it adds
    (`Config.security.record_policy`), when the pipe's options name none: the mode
    `by_label` gives the pipe's label, else `secure` for a carrier declared
    secure (`PipeIo.declare_carrier_secure`) when given, else `default`. It is data,
    chosen in the call that adds the pipe; an unmanaged mode raises
    `ValueError` when the `Config` is made."""

    default: RecordMode | str = RecordMode.SEALED
    secure: RecordMode | str | None = None
    by_label: Mapping[str, RecordMode | str] = field(default_factory=dict, hash=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "by_label", dict(self.by_label))


@dataclass(frozen=True, slots=True)
class RecordPolicyInput:
    """What `Config.security.allow_record_mode` knows of a carrier."""

    has_exporter: bool
    secure: bool
    label: str | None
    is_first_pipe: bool


@dataclass(frozen=True, slots=True)
class Principal:
    """Who a verified peer is: `kind` is `static_key` (`value` the peer's static key) or
    `other` (a host's own, with its `code`)."""

    kind: str
    value: bytes
    code: int = 0


@dataclass(frozen=True, slots=True)
class Resolution:
    """What a `Gate` knows of a Handle before any authentication
    (`Gate.resolve`): its pre-shared key and, optionally, the server's static
    key its clients pin (`None`: the `SecureServer`'s default key)."""

    psk: bytes
    static_key: _zmux.StaticKey | None = None


@dataclass(frozen=True, slots=True)
class AppData:
    """Application handshake data of one message (1, 2 or 3). `forward_secret`: under
    keys with forward secrecy (message 1 is under the pre-shared key alone, and can be
    replayed). `authenticated`: the sender passed this end's verification; it is false
    in every `VerifyInput`. Act on message 3 data only after the server's `commit`."""

    message: int
    data: bytes
    forward_secret: bool
    authenticated: bool


@dataclass(frozen=True, slots=True)
class VerifyInput:
    """What a verifier is told about the peer: its role, the Profile, its static key,
    the Handle (`psk_identity`) when the Profile has one, its credential `(type, bytes)`
    when its message carried one, this end's `local_context`, and the application data
    the peer sent so far."""

    role: Role
    profile: int
    peer_static: bytes
    psk_identity: bytes | None
    credential: tuple[int, bytes] | None
    local_context: bytes
    peer_app_data: tuple[AppData, ...]


@dataclass(frozen=True, slots=True)
class VerifyVerdict:
    """A verifier's acceptance: who the peer is; `proof_key`, the KeyId of the key whose
    transcript signature the message must then carry; and `value`, the verifier's own
    result, which comes back on the `Peer`."""

    principal: Principal
    proof_key: bytes | None = None
    value: Any = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class Peer:
    """What an Establish learned of the other end: its static key and credential, the
    verdict (`None` when it was not verified), the Profile and the record mode, the
    application data it sent, and the two post-quantum facts: `pq_confidential` (the
    handshake resists a passive quantum adversary) and `pq_authenticated` (the verdict
    named a proof key, the proof verified, and its algorithm is post-quantum)."""

    static_key: bytes
    credential: tuple[int, bytes] | None
    verdict: VerifyVerdict | None
    profile: int
    record_mode: RecordMode
    app_data: tuple[AppData, ...]
    pq_confidential: bool
    pq_authenticated: bool
    server_key_id: bytes | None = None
    """On the server, the KeyId of the static key it handshook with (the one
    `Gate.resolve` chose or the default); `None` on the client."""


class RttSource(_Enum):
    """Where a pipe's RTT estimates come from."""

    ACK = "ack"
    KERNEL = "kernel"
    PING = "ping"


class PipeRequest(NamedTuple):
    """The peer's latest request for a pipe's outbound direction."""

    priority: int
    standby: bool


@dataclass(frozen=True, slots=True)
class LaneStats:
    """The positions of one lane of a pipe; `None` for a direction the lane
    does not have."""

    lane: int
    position_sent: int | None
    position_acked: int | None
    position_received: int | None


@dataclass(frozen=True, slots=True)
class CarrierId:
    """Opaque, process-local connection identity for equality and hashing."""

    _value: int = field(repr=False)


class CarrierSource(_Enum):
    """Provider of the carrier connection's statistics."""

    UNKNOWN = "unknown"
    LINUX_TCP_INFO = "linux_tcp_info"
    DARWIN_TCP_CONNECTION_INFO = "darwin_tcp_connection_info"
    WINDOWS_SIO_TCP_INFO = "windows_sio_tcp_info"
    QUINN = "quinn"


@dataclass(frozen=True, slots=True)
class TcpSegmentCounters:
    """TCP data segments sent and total segments retransmitted."""

    data_segs_out: int
    total_retrans: int


@dataclass(frozen=True, slots=True)
class TcpPacketCounters:
    """TCP packets transmitted and retransmitted."""

    packets_sent: int
    packets_retransmitted: int


@dataclass(frozen=True, slots=True)
class QuicCounters:
    """QUIC packets sent and declared lost by the provider."""

    packets_sent: int
    packets_lost: int


@dataclass(frozen=True, slots=True)
class CarrierSample:
    """A cached connection snapshot shared by its pipes."""

    carrier_id: CarrierId
    generation: int
    direction: Direction
    source: CarrierSource
    sampled_at: int
    """Monotonic nanoseconds. A cached read returns the same timestamp."""
    counts: TcpSegmentCounters | TcpPacketCounters | QuicCounters | None
    """The measured pair, or None when the provider cannot supply it."""


class ProtocolRtt(NamedTuple):
    """Local protocol RTT sample with monotonic time and durations in seconds."""

    sampled_at: float
    value: float
    valid_for: float


type DeliveryLoad = Literal[
    "Backlogged",
    "ApplicationLimited",
    "CreditLimited",
    "LocallyLimited",
    "Unknown",
]
"""How much of a delivery window's limits the sender could establish:
`Backlogged` stream data was sent on the pipe throughout the window and no
batch it acknowledges was held back by an application-limited moment, peer
credit, local shaping or a scheduling share the pipe does not hold;
`ApplicationLimited` a batch it acknowledges was sent in an
application-limited moment and nothing waits now; `CreditLimited` the peer's
receive credit constrained it; `LocallyLimited` shaping or another local
limit did; `Unknown` at least one of credit, shaping, backlog or scheduling
share was unproven."""


class AckDelivery(NamedTuple):
    """An outbound delivery window: the bytes the peer acknowledged between
    two acknowledgements at least one round trip and the peer's maximum ACK
    delay apart and at most 1 s, never across an idle gap or a stall of the
    pipe. `start` and `end` are monotonic times on the local clock, the
    peer's receipt of the bytes of the first and of the last
    acknowledgement; `interval` is the window's duration in seconds, on the
    peer's clock when both acknowledgements carry ACK Time, else
    `end - start`. `bytes_per_second` is `delivered` over `interval`, and
    `valid_for` the longest age of the observation in seconds."""

    start: float
    end: float
    interval: float
    delivered: int
    bytes_per_second: int
    load: DeliveryLoad
    valid_for: float


class QualitySource(_Enum):
    """Where a directional quality observation comes from: measured by this
    endpoint (`LOCAL`) or reported by the peer (`PEER`)."""

    LOCAL = "Local"
    PEER = "Peer"


class QualityObservation[T](NamedTuple):
    """A directional quality value with its origin and original validity."""

    source: QualitySource
    at: float
    """Monotonic time of the observation (the end of the interval, for a
    delivery)."""
    valid_until: float | None
    """Exclusive end of validity in monotonic seconds; `None` when the clock
    cannot represent it."""
    value: T


class PeerDelivery(NamedTuple):
    """Delivery on a receive direction as reported by the peer."""

    start: float
    """Monotonic start of the reconstructed interval on the local clock."""
    interval: float
    """The interval the peer reported, in seconds: the delivery windows it
    merged since its previous report."""
    bytes: int
    """Delivered zmux bytes."""
    bytes_per_second: int


class PeerPhysicalLoss(NamedTuple):
    """Physical loss the peer reported for the carrier connection of a
    receive direction: what its counters gained between two of its samples."""

    connection: int | None
    """The process-local identity of the carrier connection
    (`CarrierLoss.connection`); `None` scopes the observation to this pipe."""
    batch_sequence: int
    """The report batch that held it, shared by the attachments of the
    connection."""
    start: float
    """Monotonic start of the reconstructed interval on the local clock."""
    interval: float
    """The time between the peer's two counter samples, in seconds. The
    interval and the observation's validity are independent of any delivery
    observation."""
    sent: int
    """Physical units the peer sent over the interval."""
    lost: int
    """Physical units lost over the interval."""

    @property
    def rate(self) -> float | None:
        """`lost / sent`; `None` when the peer reported zero sent units."""
        return self.lost / self.sent if self.sent else None


class ReceiveQueueDelay(NamedTuple):
    """Relative delay on one ordered inbound lane."""

    lane: int
    delay: float
    """Seconds above the minimum of the window."""
    downlink: float | None
    """Absolute downlink estimate in seconds (half the protocol SRTT at the
    window minimum plus `delay`); `None` when that minimum has no measured
    RTT."""


@dataclass(frozen=True, slots=True)
class ReceiveQuality:
    """Quality projected on an attachment's receive direction
    (`PipeStats.receive_quality`). `rtt` and `queue_delay` are measured here
    (`QualitySource.LOCAL`); `delivery`, `load` and `physical_loss` are the
    peer's report (`QualitySource.PEER`). A field without a current
    observation is `None` (or empty), never zero."""

    rtt: QualityObservation[float] | None
    """The latest protocol SRTT of the path, in seconds."""
    queue_delay: tuple[QualityObservation[ReceiveQueueDelay], ...]
    """The queue delay of each inbound lane (`Config.scheduling.queue_delay_window`)."""
    delivery: QualityObservation[PeerDelivery] | None
    load: QualityObservation[DeliveryLoad] | None
    """The load of the same interval as `delivery`, as the peer classified it."""
    physical_loss: QualityObservation[PeerPhysicalLoss] | None
    accepted_delivered: int
    """Cumulative bytes of the accepted reports, untimed ones included."""
    last_accepted_batch_sequence: int
    """The sequence of the last accepted report for this attachment."""


@dataclass(frozen=True, slots=True)
class PipeStats:
    """A snapshot of one attachment. Durations in seconds, rates in bytes per
    second, points in time on the `time.monotonic()` clock; estimates and
    the fields that need acknowledgements are `None` until known."""

    accounts: dict[str, ShapingAccountStats]
    """The readings of the budget's accounts for this pipe, by name: its own pipe
    instances in full, and what its units paid from direction accounts."""
    local_accounts: dict[str, ShapingAccountStats]
    """The same readings of the local accounts."""
    clipped_bytes: int
    """Accompanying padding asked less the padding admitted, over this pipe's
    units whose charge could not pay all of it."""
    record_splits: int
    """Optional record boundaries admitted by shaping."""
    record_split_rejected_overhead_limit: int
    """Optional boundaries refused by a window account."""
    injection_accepted_requests: int
    """Cover requests committed."""
    injection_rejected_requests: int
    """Cover requests refused for one of the five counted reasons."""
    injection_target_met_requests: int
    """Volume targets met by proved output without a cover submission."""
    injection_rejected_disabled: int
    """Cover requests refused because cover was disabled."""
    injection_rejected_rate_limit: int
    """Cover requests refused because of the rate limit."""
    injection_rejected_clipped_room: int
    """Cover requests refused because the available room was insufficient."""
    injection_rejected_insufficient_credit: int
    """Cover requests refused because their charge had too little credit."""
    injection_rejected_overhead_limit: int
    """Cover requests refused because of the overhead limit."""

    record_mode: RecordMode | None
    pipe: PipeId
    held: bool
    """The attachment is held by either end: joined and probed, carrying no
    traffic."""
    held_by: frozenset[Literal["local", "peer"]]
    """Who holds it: this endpoint (`Pipe.update(hold=...)`, `PipeOptions.hold`)
    and/or the peer."""
    hold_settled: bool
    """This end's hold settled: the peer applied it and every record already
    sent on the pipe was acknowledged or reinjected (`Pipe.wait_held()`);
    `False` without a local hold."""
    member_id: int | None
    """The member owning the pipe; `None` before the attachment is indexed."""
    health: PipeHealth
    """Directional service and stability from the same capture."""
    accounting: PipeAccounting | None
    """Attribution and live or retired lane totals when enabled."""
    protocol_rtt: ProtocolRtt | None
    """Current local protocol RTT sample."""
    protocol_min_rtt: ProtocolRtt | None
    """Same-source minimum local protocol RTT sample."""
    ack_delivery: AckDelivery | None
    """Most recent ACK delivery interval from the current service generation."""
    carrier_loss: CarrierLoss | None
    """A qualified loss interval scoped to the physical carrier, if available."""
    receive_quality: ReceiveQuality | None
    """Quality projected on the receive direction; `None` for a pipe without
    one."""

    local: bool
    """This endpoint joined the attachment."""
    peer_attached: bool
    """The peer attached the pipe: it confirmed the join."""
    fate_group: int
    label: str | None
    carrier: CarrierKind | str | None
    """The carrier's kind, if the adapter declares one."""
    variant: str | None
    """The carrier's variant (`PipeIo.variant`, `Decision.variant`)."""
    inbound: InboundState | str | None
    outbound: OutboundState | str | None
    attached_for: float
    epoch: int | None
    """The session epoch the attachment joined in (0 for pipe 0)."""
    replace_by: float | None
    """When a carrier of an older epoch is to be replaced by a new join, by
    the epoch policy's period."""
    suspect_count: int
    failure_count: int
    failure: str | None
    send_priority: int
    send_priority_source: PrioritySource | str
    standby: bool
    standby_source: PrioritySource | str
    receive_priority: int
    receive_standby: bool
    request_seq: int
    """The sequence number of the last PIPE_STATUS request sent."""
    peer_request: PipeRequest | None
    weight: int
    probation_until: float | None
    in_probation: bool
    revalidating: bool
    eligible: bool
    writable: bool
    saturated: bool
    rtt_source: RttSource | str | None
    smoothed_rtt: float | None
    min_rtt: float | None
    latest_rtt: float | None
    """The most recent RTT sample of this pipe, from the source `rtt_source`
    names; `None` before the first."""
    since_last_rtt: float | None
    """The age of `latest_rtt` on the session clock; `None` when
    `latest_rtt` is."""
    rttvar: float | None
    one_way_delay: float | None
    delivery_rate: int | None
    queued_bytes: int | None
    """Bytes the outbound carrier holds unsent, summed over the lanes; `None`
    where its adapter reports no count. Only the carrier's part of the
    pipe's queue: bytes of write calls in progress are not included."""
    queue_delay: float | None
    bytes_in_flight: int | None
    bytes_sent: int
    bytes_received: int
    bytes_acked: int | None
    records_sent: int
    records_received: int
    bytes_reinjected: int
    bytes_lost: int | None
    """The outbound carrier bytes, framing included, sent and not
    acknowledged when the pipe failed (reinjection sends them again
    elsewhere, unlike `bytes_reinjected`, the stream payload sent again); 0
    before a failure, `None` until acknowledgements are known. zmux loses
    no record on a live pipe."""
    records_lost: int | None
    """`bytes_lost` in records, an estimate (rounded up)."""
    carrier_sample: CarrierSample | None
    """The carrier connection's most recent on-demand observation."""
    bytes_opportunistic: int
    bytes_redundant: int
    bytes_duplicate_received: int
    pings_sent: int
    pings_answered: int
    since_last_ack: float | None
    since_last_receive: float | None
    since_last_traffic: float | None
    """Seconds since a record with a traffic frame (STREAM, RESET_STREAM,
    RESET_STREAM_AT, STOP_SENDING or DATAGRAM) was sent or completely
    received on the pipe, or since it became live; probes,
    acknowledgements, other control frames and padding do not count.
    `None` while neither direction is live."""
    lanes_out: int
    lanes_in: int
    lanes_refused: int
    lanes: tuple[LaneStats, ...]
    """Per lane, for a pipe with lanes; empty without."""


@dataclass(frozen=True, slots=True)
class StreamStats:
    """A snapshot of a stream. Payload counters exclude the preamble.
    Both parts of a bidirectional stream return the same snapshot, which
    keeps its final values after the session releases the stream."""

    bytes_written: int
    bytes_sent: int
    """Payload bytes put into STREAM frames, each copy again."""
    bytes_acknowledged: int
    bytes_received: int
    """Distinct payload bytes received, read or not."""
    bytes_read: int
    datagrams_sent: int
    datagrams_received: int
    datagrams_dropped_recv: int
    """Receive drops on this stream, including session-wide overflow."""
    datagrams_expired_recv: int
    """Datagrams whose local receive lifetime expired in the queue."""
    datagram_bytes_sent: int
    datagram_bytes_received: int
    send_buffered: int
    """Written stream bytes not yet handed to any pipe."""
    retained: int
    """Distinct sent stream bytes awaiting acknowledgement in multipath."""
    recv_buffered: int
    recv_window: int
    pipe: PipeId | None
    """The pipe the sending direction is bound to under `affinity`."""


@dataclass(frozen=True, slots=True)
class AdmissionVariants:
    """The admission's verdicts per label from `Listener.variant_stats()`."""

    variants: Mapping[str, VariantStats] = field(default_factory=dict, hash=False)


@dataclass(frozen=True, slots=True)
class VariantStats:
    """The admission's verdicts on the carriers it labelled with one
    variant. `takeover` counts dispatches to the byte-stream target.
    These carriers count in the totals of `AdmissionStats` as well."""

    accepted: int = 0
    fallback: int = 0
    stalled: int = 0
    closed: int = 0
    takeover: int = 0


@dataclass(frozen=True, slots=True)
class AdmissionStats:
    """What a listener's admission decided: counts since it was made, each
    carrier that took a source slot counted once its outcome is known; all 0
    without an admission. `accepted` carriers count once more in the other
    `ListenerStats` fields. `fallback` counts handoffs to a host, including
    those routed there after a peek timeout. `takeover` counts handoffs to
    the byte-stream target when the host callback begins. `stalled` counts
    stalls when they start and targetless HTTP fallbacks answered with 404.
    `closed` also counts
    a verdict where it does not apply (an `accept` beyond the prefix, a
    `more` or `DEFER` out of place), a failing decide, one cancelled by the
    listener's close, a message-framed carrier without a first message to
    decide on, an oversized first message on an ordinary carrier, and a
    deferred decision whose carrier ended first. `stall_overflow` counts
    a stall closed at once when its source already stalls
    `max_pending_per_source - 1` carriers, stalls occupy half of
    `max_pending`, or the listener closes. `too_large` counts a deferred
    first message after an upgrade that exceeds `Admission.max_message`.
    `peek_timed_out` counts admission that ends at the peek deadline.
    `handshake_failed` counts an outer handshake (TLS, HTTP
    upgrade, QUIC) that failed or timed out, counted here and not in
    `setup_failures`. A deferral is no outcome of its own."""

    accepted: int = 0
    fallback: int = 0
    stalled: int = 0
    closed: int = 0
    stall_overflow: int = 0
    too_large: int = 0
    peek_timed_out: int = 0
    handshake_failed: int = 0
    takeover: int = 0


@dataclass(frozen=True, slots=True)
class ListenerStats:
    """What happened to a listener's carriers: counts since it was made.
    `rejected` counts the listener's own rejections only (nothing sent for any);
    the admission's decisions are in `admission`. `peak_pending` is the
    highest number of pending carrier slots held at once, including stalls."""

    sessions: int
    joins: int
    setup_failures: int
    rejected: int
    refused: int
    timed_out: int
    admission: AdmissionStats = AdmissionStats()
    peak_pending: int = 0


class CarrierKind(_Enum):
    """A carrier kind of a carrier mode (`Candidate.kind`)."""

    WEBSOCKET = "websocket"
    STREAMING = "streaming"
    SPLIT = "split"
    EXCHANGE = "exchange"
    QUIC = "quic"
    HTTP3 = "http3"
    WEBTRANSPORT = "webtransport"
    RAW = "raw"
    """A reliable ordered byte connection with no framing of its own (TCP, TLS)."""


class CarrierRetryProfile(_Enum):
    """Explicit deployment profiles for carrier retry."""

    SHORT_DROP_RESILIENT = "short_drop_resilient"
    """Uses 30 s to 30 min exponential backoff with symmetric jitter and a short-drop floor."""


class CacheOutcome(_Enum):
    """What a host learnt of a candidate after dialling it
    (`CarrierCache.report`)."""

    USABLE = "usable"
    """Usable, as a chosen candidate."""
    FAILED = "failed"
    """An ordinary failure: the backoff doubles."""
    REJECTED = "rejected"
    """A definitive path rejection."""
    SURVIVED = "survived"
    SHORT_DROP = "short_drop"
    LATE_DROP = "late_drop"
    LIFETIME = "lifetime"
    PERFORMANCE = "performance"
    RECOVERED = "recovered"


class ReplayVerdict(_Enum):
    """The result of `ReplayFilter.check`."""

    FRESH = "fresh"
    """Accepted, and recorded."""
    SEEN = "seen"
    """The key was seen within the window."""
    OUTSIDE = "outside"
    """The stamp is outside the window, or before `not_before`."""
    FULL = "full"
    """The filter holds its maximum of keys: nothing new is accepted."""


class Framing(_Enum):
    """How a carrier delivers records (`classify_first_bytes`)."""

    BYTE_STREAM = "byte_stream"
    """Concatenated records, each with its Size field."""
    RECORDS = "records"
    """Each carrier message is one record's frames."""


class AdmissionStage(_Enum):
    """What of a carrier an admission decides on (`CarrierInfo.stage`)."""

    HEAD = "head"
    """An HTTP request head: no prefix, a credential in a request header
    field."""
    CARRIER = "carrier"
    """The carrier's start: its first bytes, or its first message."""


class FirstBytes(_Enum):
    """What `classify_first_bytes` tells about a carrier's first bytes."""

    NEED_MORE = "need_more"
    """More bytes are needed to tell."""
    RECORD = "record"
    """They can begin a first record."""
    OTHER = "other"
    """They cannot."""


class JoinPrefix(_Enum):
    """What `Listener.join_prefix` tells about a carrier's prefix."""

    KNOWN = "known"
    """A Join Hello whose Locator names a current session."""
    UNKNOWN = "unknown"
    """A Join Hello whose Locator names no current session."""
    NOT_JOIN = "not_join"
    """Not a Join Hello, or a malformed one."""
    NEED_MORE = "need_more"
    """The prefix ends inside the Hello's head: more bytes are needed."""


@dataclass(frozen=True, slots=True)
class TlsState:
    """What the TLS or QUIC handshake this process ran for a carrier
    negotiated. No proof of an end-to-end handshake."""

    alpn: bytes | None = None
    server_name: str | None = None


@dataclass(frozen=True, slots=True)
class CarrierIdentity:
    """Who a new carrier comes from, as the hooks of its setup see it: built
    once per carrier, so `offer_config`, `session_config` and `on_abandon`
    are given the same view.

    `info` is the outer carrier as the admission saw it: source, peer, the
    server name and the application protocol of a TLS or QUIC handshake this
    process ran, and the request head of an HTTP carrier. An inbound
    transform changes nothing here; while an outer handshake still runs
    (parameters in TLS 1.3 half-RTT data) `info` holds the source, the peer,
    the server name and the application protocol only. `entry` is the value
    of the admission that accepted the carrier (`None`: none). `admitted` is
    who the carrier authenticated as, such as the value a secure carrier's
    gate committed; otherwise `entry`."""

    info: CarrierInfo
    entry: Any
    admitted: Any


@dataclass(frozen=True, slots=True)
class SecureLayer:
    """What a secure carrier's handshake knows of its client when its answer
    carries the session's transport parameters: the Handle of the client's
    pre-shared key, the Profile, the record mode and the identifier of the
    server's static key in use."""

    handle: bytes
    profile: int
    record_mode: RecordMode
    server_key_id: bytes


@dataclass(frozen=True, slots=True)
class OfferRequest:
    """What `ListenerConfig(offer_config=...)` is asked about: `carrier`, with
    nobody authenticated yet (`carrier.admitted` is `carrier.entry`), and
    `layer`, the secure handshake whose answer carries the parameters, or
    `None` when they are a record of their own."""

    carrier: CarrierIdentity
    layer: SecureLayer | None


@dataclass(frozen=True, slots=True)
class SessionRequest:
    """What `ListenerConfig(session_config=...)` is asked about: a carrier
    identified as a new session. `offered` is a copy of the `Config` whose
    transport parameters were planned or sent on it, the one `offer_config`
    returned or else the listener's, and `None` when none were offered. The
    copy keeps the same configuration snapshot, including its read-only
    mappings and shared budgets and hooks. The returned
    `Config` must agree with it (`request.offered.replace(...)`); returning
    `None` selects it."""

    carrier: CarrierIdentity
    offered: Config | None


class AbandonReason(_Enum):
    """Why a new session never reached `Listener.accept`
    (`ListenerConfig(on_abandon=...)`)."""

    REJECTED = "rejected"
    """Closed for a reason it does not tell, such as an invalid
    configuration."""
    HOST_REFUSED = "host_refused"
    """`session_config` refused it: it raised `RefusalError`,
    `VerifyRejectedError` or `VerifyUnavailableError`."""
    HOST_FAILED = "host_failed"
    """The host's own code failed: `session_config` raised another exception
    or returned what is no `Config`."""
    REFUSED = "refused"
    """The listener was draining or closing, or a listener or session
    limit was reached."""
    TIMED_OUT = "timed_out"
    """A bound of the listener passed."""
    SETUP_FAILED = "setup_failed"
    """The carrier's setup did not complete."""
    NOT_ADMITTED = "not_admitted"
    """The admission closed or stalled it."""
    FALLBACK = "fallback"
    """The fallback of the listener failed."""


class CandidateOutcome(_Enum):
    """How one try of a candidate fared."""

    USABLE = "usable"
    TIMED_OUT = "timed_out"
    REFUSED = "refused"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class CandidateResult:
    """One try of a carrier mode's candidate: `joined` when it was tried as
    a further pipe of the established session; `error` unless usable;
    `variant` the candidate's."""

    carrier: CarrierKind | str
    outcome: CandidateOutcome | str
    joined: bool
    error: str | None
    variant: str | None = None


def _candidate_result(fields: dict[str, Any]) -> CandidateResult:
    return CandidateResult(
        _enum_of(CarrierKind, fields["carrier"]),
        _enum_of(CandidateOutcome, fields["outcome"]),
        fields["joined"],
        fields["error"],
        fields["variant"],
    )


class PhysicalDirection(_Enum):
    """The endpoint's direction on a billed leg."""

    SEND = "send"
    RECEIVE = "receive"


class PhysicalPrecision(_Enum):
    """How completely the known bytes cover the selected legs."""

    UNAVAILABLE = "unavailable"
    LOWER_BOUND = "lower_bound"
    EXACT = "exact"


class PhysicalGapReason(_Enum):
    """Why part of the billed traffic has no authoritative count."""

    TAIL = "tail"
    HEAD = "head"
    COUNTER_REGRESSION = "counter_regression"
    OBSERVER_CUT = "observer_cut"
    OVERFLOW = "overflow"
    MISSING_TRAFFIC = "missing_traffic"


@dataclass(frozen=True, slots=True, kw_only=True)
class PhysicalLegId:
    """Identifies disjoint billed traffic in one direction on a line."""

    line: str = field(kw_only=False)
    leg: str
    direction: PhysicalDirection


@dataclass(frozen=True, slots=True, kw_only=True)
class PhysicalObserver:
    """Names the authoritative counter provider, its boundary and its scope."""

    name: str = field(kw_only=False)
    boundary: str
    scope: str
    classes: tuple[str, ...] = ()
    """Traffic classes covered, empty for all traffic in the scope."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PhysicalLegConfig:
    """Defines a billed leg and its optional authoritative observer."""

    id: PhysicalLegId = field(kw_only=False)
    observer: PhysicalObserver | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class PhysicalCounter:
    """A dated cumulative billed-byte counter from one observer."""

    at: float = field(kw_only=False)
    """Timestamp in seconds on the `time.monotonic()` clock."""
    generation: int
    """Positive generation number, increased when the counter resets."""
    bytes: int
    """Cumulative billed bytes in this generation."""
    from_zero: bool = False
    """Attests that the generation began at zero."""
    final_cut: bool = False
    """Marks the final counter of this generation."""
    missing_traffic: tuple[str, ...] = ()
    """Traffic classes or intervals the provider did not observe."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PhysicalGap:
    """A gap in a leg's physical coverage."""

    leg: PhysicalLegId
    generation: int | None
    observer: str | None
    reason: PhysicalGapReason
    traffic: str | None
    """The missing class or interval when the reason is MISSING_TRAFFIC."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PhysicalCoverage:
    """A snapshot of known billed bytes and their coverage."""

    precision: PhysicalPrecision
    scope: str | None
    boundary: str | None
    known_bytes: int
    legs_counted: int
    missing_legs: tuple[PhysicalLegId, ...]
    gaps: tuple[PhysicalGap, ...]
    final_cut: bool
    """Whether every selected leg reached a final cut or was finished."""


@dataclass(frozen=True, slots=True)
class PressureEvent:
    """One pressure transition. Sequence gaps indicate coalesced events."""

    sequence: int
    """Transition number, starting at one."""
    pressure: bool
    """Pressure state after the transition."""
    used: int
    """Committed bytes at the transition."""
    limit: int | None
    """Byte limit at the transition, or None for unlimited."""


@dataclass(frozen=True, slots=True)
class SessionMemory:
    """Detached memory ledger totals attributed to one session."""

    generation: int
    """Generation of this consistent ledger cut."""
    committed: int
    """Total charged bytes, including outstanding promises."""
    overflow: bool
    """Whether any reported byte count saturated."""
    net_releasable: int
    """Bytes refundable immediately on close."""
    reserved_uncommitted: int
    """Reserved write room awaiting commit."""
    preamble_unsent: int
    """Preamble bytes awaiting dispatch."""
    preamble_in_flight: int
    """Dispatched preamble bytes awaiting acknowledgement."""
    flight_bytes: int
    """Total logical bytes in flight."""
    foreign: int
    """Capacity of transferred roots."""
    capsule_backing: int
    """Capsule storage capacity."""
    datagram_metadata: int
    """Live datagram entry metadata bytes."""
    receive_descriptor_capacity: int
    """Receive descriptor capacity in bytes."""
    core_committed: int
    """Bytes charged to the core."""
    carrier_committed: int
    """Bytes charged to carrier adapters."""
    asyncio_committed: int
    """Bytes charged to convenience writers, including overhead."""
    asyncio_queued: int
    """Convenience payload waiting for handoff."""
    asyncio_flushing: int
    """Convenience payload being handed to the core."""
    live_unique_backing: int
    """Live allocation capacity counted once per backing."""
    unfulfilled_credit_reserve: int
    """Bytes reserved for outstanding credit."""
    metadata_reserve: int
    """Bytes reserved for unmaterialized metadata."""
    unspent_progress_workspace: int
    """Unused bytes reserved for progress."""
    loaned: int
    """Live capacity pinned by outstanding loans."""
    gap_pinned: int
    """Live capacity pinned by acknowledgement gaps."""
    workspace_in_use: int
    """Live capacity in use for progress."""
    datagram_backing: int
    """Live datagram capacity."""
    carrier_backing: int
    """Live carrier capacity."""
    send_buffered: int
    """Unsent application bytes admitted by the core."""
    retained: int
    """Distinct sent application bytes awaiting acknowledgement."""
    recv_buffered: int
    """Buffered stream payload bytes."""
    outstanding_credit: int
    """Unfulfilled receive positions."""
    datagram_send_bytes: int
    """Held outgoing datagram payload bytes."""
    datagram_receive_bytes: int
    """Queued incoming datagram payload bytes."""
    datagram_receive_entries: int
    """Incoming datagram entry count."""


@dataclass(frozen=True)
class MemorySnapshot(SessionMemory):
    """One cut across all users of a shared budget."""

    # Only budget-specific fields need slots. The session projection
    # supplies storage for every shared ledger field.
    __slots__ = ("idle_cache", "limit", "pressure", "pressure_coalesced", "sequence")

    limit: int | None
    """Byte limit, or None for unlimited."""
    pressure: bool
    """Host pressure at this cut."""
    sequence: int
    """Number of pressure transitions."""
    pressure_coalesced: int
    """Pending deliveries replaced by newer transitions."""
    idle_cache: int
    """Reclaimable cache bytes outside commitments."""


@dataclass(frozen=True, slots=True)
class SessionStats:
    """A snapshot of the session's statistics. Carrier bytes count every byte
    of the records; the application bytes (`bytes_written`, `bytes_read`,
    `datagram_bytes_*`) are the session's totals. Durations in seconds;
    the RTT fields are `None` before the first sample."""

    drain_outcome: str
    """Local handoff result frozen at termination, independent of the peer close code."""
    memory: SessionMemory
    """Ledger attribution at the session statistics cut."""
    record_splits: int
    """Optional record boundaries admitted by shaping."""
    record_split_rejected_overhead_limit: int
    """Optional boundaries refused by a window account."""
    injection_accepted_requests: int
    """Cover requests committed."""
    injection_rejected_requests: int
    """Cover requests refused for one of the five counted reasons."""
    injection_target_met_requests: int
    """Volume targets met by proved output without a cover submission."""
    injection_rejected_disabled: int
    """Cover requests refused because cover was disabled."""
    injection_rejected_rate_limit: int
    """Cover requests refused because of the rate limit."""
    injection_rejected_clipped_room: int
    """Cover requests refused because the available room was insufficient."""
    injection_rejected_insufficient_credit: int
    """Cover requests refused because their charge had too little credit."""
    injection_rejected_overhead_limit: int
    """Cover requests refused because of the overhead limit."""

    bytes_sent: int
    bytes_received: int
    records_sent: int
    records_received: int
    bytes_written: int
    bytes_read: int
    datagram_bytes_sent: int
    datagram_bytes_received: int
    streams_opened_local: int
    streams_opened_remote: int
    streams_active: int
    stream_credit_waits: int
    datagrams_sent: int
    datagrams_received: int
    datagrams_sent_channel: int
    """Of `datagrams_sent`, those that went on a carrier datagram channel."""
    datagrams_received_channel: int
    datagrams_dropped_send: int
    datagrams_dropped_recv: int
    """Receive drops, including queue, byte and memory limits."""
    packet_resource_refusals: int
    """Physical funding refusals on send."""
    datagrams_dropped_resource: int
    """Receive drops for insufficient funding."""
    datagrams_dropped_limit: int
    datagram_copy_budget_dropped: int
    """Requested extra copies not sent for the copy budget or `datagram_send_bytes`."""
    datagram_copy_path_dropped: int
    """Requested extra copies not sent for want of a usable path."""
    datagram_copy_independence_dropped: int
    """Requested extra copies not sent because independence could not be shown."""
    no_effect_budget: int
    smoothed_rtt: float | None
    min_rtt: float | None
    latest_rtt: float | None
    mean_deviation: float | None
    bytes_reinjected: int
    bytes_opportunistic: int
    penalties: int
    reinjections: int
    bytes_redundant: int
    bytes_duplicate_received: int
    send_buffered: int
    """Written stream bytes not yet handed to any pipe."""
    recv_buffered: int
    retained: int
    """Distinct sent stream bytes awaiting acknowledgement in multipath."""
    pipes_active: int
    pipes_added: int
    pipe_failures: int
    join_auth_failures: int
    log_lines_dropped: int
    join_pending: int
    join_batch_dropped: int
    join_failures: int
    join_replays: int
    join_refusals: int
    held_arrivals: int
    """Frames that arrived on a held attachment although a held direction
    carries only keep-alive frames; diagnostic, never an error."""
    suspensions: int
    suspended_time: float
    scheduler_answers: int
    scheduler_fallbacks: int
    first_flight_timeouts: int
    peer_quality_discards: int
    """Misplaced PIPE_QUALITY reports and entries over the delivered-byte bound."""
    carrier: CarrierKind | str | None = None
    """The carrier kind a carrier mode chose (the latest after a switch)."""
    carrier_candidates: tuple[CandidateResult, ...] = ()
    """The tries of the mode's candidates, in order (the latest 64)."""

    def __post_init__(self) -> None:
        if self.carrier is not None:
            object.__setattr__(self, "carrier", _enum_of(CarrierKind, self.carrier))
        object.__setattr__(self, "carrier_candidates", tuple(self.carrier_candidates))


class EventKind(_Enum):
    """`Event.kind` values."""

    PIPE_HEALTH_CHANGED = "PipeHealthChanged"
    TARGET_CHANGED = "TargetChanged"
    BATCH_RESERVED = "BatchReserved"
    BATCH_ROLLED_BACK = "BatchRolledBack"
    DRAIN_COMMITTED = "DrainCommitted"
    ATTEMPT_STARTED = "AttemptStarted"
    ATTEMPT_FINISHED = "AttemptFinished"
    QUOTA_CARRIER_CHANGED = "QuotaCarrierChanged"
    PIPE_ADDED = "PipeAdded"
    PIPE_JOINED = "PipeJoined"
    PIPE_SUSPECT = "PipeSuspect"
    PIPE_RECOVERED = "PipeRecovered"
    PIPE_FAILED = "PipeFailed"
    PIPE_CLOSED = "PipeClosed"
    JOIN_AUTH_FAILED = "JoinAuthFailed"
    PIPE_PRIORITY_CHANGED = "PipePriorityChanged"
    PIPE_HOLD = "PipeHold"
    PIPE_HOLD_SETTLED = "PipeHoldSettled"
    PIPE_QUALITY_CHANGED = "PipeQualityChanged"
    TIER_SATURATION = "TierSaturation"
    CAPACITY_BELOW = "CapacityBelow"
    CAPACITY_RESTORED = "CapacityRestored"
    GO_AWAY_RECEIVED = "GoAwayReceived"
    SESSION_SUSPENDED = "SessionSuspended"
    SESSION_RESUMED = "SessionResumed"
    RESUME_UNATTENDED = "ResumeUnattended"
    PIPES_RETIRED = "PipesRetired"
    CARRIER_CANDIDATE = "CarrierCandidate"
    CARRIER_CHOSEN = "CarrierChosen"
    EPOCH_COMMITTED = "EpochCommitted"
    EPOCH_DELETED = "EpochDeleted"
    DATAGRAM_PATH_CHANGED = "DatagramPathChanged"
    UNKNOWN = "Unknown"


@dataclass(frozen=True, slots=True)
class Event:
    """Base of session events; match on the subclass or on `kind`."""

    kind: ClassVar[EventKind]


@dataclass(frozen=True, slots=True)
class PipeAdded(Event):
    """A local outbound pipe direction appeared (a join began, or pipe 0);
    `carrier` is the pipe's carrier kind."""

    kind: ClassVar[EventKind] = EventKind.PIPE_ADDED
    pipe: PipeId
    carrier: CarrierKind | str | None = None


@dataclass(frozen=True, slots=True)
class PipeJoined(Event):
    """An outbound pipe direction became active."""

    kind: ClassVar[EventKind] = EventKind.PIPE_JOINED
    pipe: PipeId
    carrier: CarrierKind | str | None = None


@dataclass(frozen=True, slots=True)
class PipeSuspect(Event):
    """An outbound pipe direction stopped making progress."""

    kind: ClassVar[EventKind] = EventKind.PIPE_SUSPECT
    pipe: PipeId
    carrier: CarrierKind | str | None = None


@dataclass(frozen=True, slots=True)
class PipeRecovered(Event):
    """A suspect outbound pipe direction is active again."""

    kind: ClassVar[EventKind] = EventKind.PIPE_RECOVERED
    pipe: PipeId
    carrier: CarrierKind | str | None = None


@dataclass(frozen=True, slots=True)
class PipeFailed(Event):
    """An outbound pipe direction failed, for the reason `failure`. Terminal."""

    kind: ClassVar[EventKind] = EventKind.PIPE_FAILED
    pipe: PipeId
    failure: str | None
    carrier: CarrierKind | str | None = None


@dataclass(frozen=True, slots=True)
class PipeClosed(Event):
    """A pipe direction ended: the `OUTBOUND` one closed, or the `INBOUND`
    one ended. Terminal; retirement is reported by `PipesRetired`."""

    kind: ClassVar[EventKind] = EventKind.PIPE_CLOSED
    pipe: PipeId
    half: PipeHalf | str
    carrier: CarrierKind | str | None = None


@dataclass(frozen=True, slots=True)
class JoinAuthFailed(Event):
    """`count` joins failed with this `reason` since the last such event was
    read (one event per reason, `count` at least 1; a `Tracer` gets one event
    per failure, with `count` 1)."""

    kind: ClassVar[EventKind] = EventKind.JOIN_AUTH_FAILED
    reason: str
    count: int


@dataclass(frozen=True, slots=True)
class PipePriorityChanged(Event):
    """A pipe's effective outbound priority, standby flag or weight changed."""

    kind: ClassVar[EventKind] = EventKind.PIPE_PRIORITY_CHANGED
    pipe: PipeId
    send_priority: int
    standby: bool
    weight: int
    source: PrioritySource


@dataclass(frozen=True, slots=True)
class PipeHold(Event):
    """An attachment became held or was released, or who holds it changed."""

    kind: ClassVar[EventKind] = EventKind.PIPE_HOLD
    pipe: PipeId
    held: bool
    """Held by either end."""
    held_by: frozenset[Literal["local", "peer"]]


@dataclass(frozen=True, slots=True)
class PipeHoldSettled(Event):
    """This end's hold of an attachment settled (`Pipe.wait_held()`). The
    release of a hold is a `PipeHold` event."""

    kind: ClassVar[EventKind] = EventKind.PIPE_HOLD_SETTLED
    pipe: PipeId
    held_by: frozenset[Literal["local", "peer"]]


@dataclass(frozen=True, slots=True)
class PipeQualityChanged(Event):
    """A pipe's estimates left their band. Seconds; bytes per second."""

    kind: ClassVar[EventKind] = EventKind.PIPE_QUALITY_CHANGED
    pipe: PipeId
    smoothed_rtt: float | None
    delivery_rate: int | None


@dataclass(frozen=True, slots=True)
class TierSaturation(Event):
    """The outbound tier of `priority` entered or left saturation."""

    kind: ClassVar[EventKind] = EventKind.TIER_SATURATION
    priority: int
    saturated: bool


@dataclass(frozen=True, slots=True)
class CapacityBelow(Event):
    """Outbound capacity (bytes per second) fell below the configured floor."""

    kind: ClassVar[EventKind] = EventKind.CAPACITY_BELOW
    rate: int


@dataclass(frozen=True, slots=True)
class CapacityRestored(Event):
    """Outbound capacity (bytes per second) recovered."""

    kind: ClassVar[EventKind] = EventKind.CAPACITY_RESTORED
    rate: int


@dataclass(frozen=True, slots=True)
class GoAwayReceived(Event):
    """The peer sent GOAWAY: streams below the watermarks may be processed;
    `code` is the peer's application error code."""

    kind: ClassVar[EventKind] = EventKind.GO_AWAY_RECEIVED
    max_bidi: int
    max_uni: int
    code: int


@dataclass(frozen=True, slots=True)
class SessionSuspended(Event):
    """Every pipe in a direction was lost; the session waits for a pipe to resume."""

    kind: ClassVar[EventKind] = EventKind.SESSION_SUSPENDED


@dataclass(frozen=True, slots=True)
class SessionResumed(Event):
    """The session left the suspended state."""

    kind: ClassVar[EventKind] = EventKind.SESSION_RESUMED


@dataclass(frozen=True, slots=True)
class ResumeUnattended(Event):
    """The session can rejoin and suspended without a
    running pipe pool: nothing will dial, and it ends at the grace period unless the
    application adds a pipe. It follows `SessionSuspended` and is also logged as a
    warning."""

    kind: ClassVar[EventKind] = EventKind.RESUME_UNATTENDED


@dataclass(frozen=True, slots=True)
class PipesRetired(Event):
    """Pipes were retired since the last such event was read; `last` holds up
    to four of their IDs, oldest first. `failed` counts the retired pipes that
    ended failed and `closed` the others, those whose terminal state the
    application had not read (a `PipeFailed` or `PipeClosed` of the pipe; one
    never queued counts as unread). A `Tracer` gets one per retired pipe, with
    `retired` 1 and the pipe in `failed` or in `closed`."""

    kind: ClassVar[EventKind] = EventKind.PIPES_RETIRED
    retired: int
    failed: int
    closed: int
    last: tuple[PipeId, ...]


@dataclass(frozen=True, slots=True)
class CarrierCandidate(Event):
    """A carrier mode tried a candidate, as the session or (`joined`) as a
    further pipe; `variant` is the candidate's."""

    kind: ClassVar[EventKind] = EventKind.CARRIER_CANDIDATE
    carrier: CarrierKind | str
    outcome: CandidateOutcome | str
    joined: bool
    variant: str | None = None


@dataclass(frozen=True, slots=True)
class CarrierChosen(Event):
    """A carrier mode chose the session's carrier kind: when the session was
    established, and again on every switch; `variant` is the candidate's."""

    kind: ClassVar[EventKind] = EventKind.CARRIER_CHOSEN
    carrier: CarrierKind | str
    variant: str | None = None


@dataclass(frozen=True, slots=True)
class EpochCommitted(Event):
    """The session committed an epoch: its secret is known, and joins of it are
    accepted. The latest when several were not read."""

    kind: ClassVar[EventKind] = EventKind.EPOCH_COMMITTED
    epoch: int


@dataclass(frozen=True, slots=True)
class EpochDeleted(Event):
    """An epoch, its keys and its Locators were deleted. The latest when several were
    not read."""

    kind: ClassVar[EventKind] = EventKind.EPOCH_DELETED
    epoch: int


@dataclass(frozen=True, slots=True)
class DatagramPathChanged(Event):
    """The eligible original-copy or native channel datagram capacity changed."""

    kind: ClassVar[EventKind] = EventKind.DATAGRAM_PATH_CHANGED
    path: DatagramPath


@dataclass(frozen=True, slots=True)
class PipeHealthChanged(Event):
    """A committed health change for one local attachment direction."""

    kind: ClassVar[EventKind] = EventKind.PIPE_HEALTH_CHANGED
    change: PipeHealthChange


@dataclass(frozen=True, slots=True)
class TargetChanged(Event):
    """A managed session committed a controller binding or target revision."""

    kind: ClassVar[EventKind] = EventKind.TARGET_CHANGED
    generation: int
    """The session-local identity of the binding."""
    revision: int
    """The installed target revision."""
    initial: bool
    """Whether this is the binding's initial target."""
    predecessor: int | None
    """The replaced binding on takeover, when present."""


@dataclass(frozen=True, slots=True)
class BatchReserved(Event):
    """A controller reserved work for a target revision."""

    kind: ClassVar[EventKind] = EventKind.BATCH_RESERVED
    generation: int
    """The originating controller binding."""
    revision: int
    """The target revision."""
    batch: int
    """The session-local capacity batch identifier."""


@dataclass(frozen=True, slots=True)
class BatchRolledBack(Event):
    """A controller rolled back a capacity batch."""

    kind: ClassVar[EventKind] = EventKind.BATCH_ROLLED_BACK
    generation: int
    """The originating controller binding."""
    batch: int
    """The session-local capacity batch identifier."""


@dataclass(frozen=True, slots=True)
class DrainCommitted(Event):
    """A controller committed a member retirement."""

    kind: ClassVar[EventKind] = EventKind.DRAIN_COMMITTED
    generation: int
    """The originating controller binding."""
    batch: int
    """The session-local capacity batch identifier."""
    member: int
    """The retiring member."""


@dataclass(frozen=True, slots=True)
class AttemptStarted(Event):
    """A controller started a carrier opener."""

    kind: ClassVar[EventKind] = EventKind.ATTEMPT_STARTED
    generation: int
    """The originating controller binding."""
    batch: int
    """The session-local capacity batch identifier."""
    attempt: int
    """The session-local attempt identifier."""


@dataclass(frozen=True, slots=True)
class AttemptFinished(Event):
    """A controller settled one attempt. Attempt zero means refusal before opener entry."""

    kind: ClassVar[EventKind] = EventKind.ATTEMPT_FINISHED
    generation: int
    """The originating controller binding."""
    batch: int
    """The session-local capacity batch identifier."""
    attempt: int
    """The session-local attempt identifier."""
    reason: str
    """The terminal reason."""


class AffinityCause(_Enum):
    """Why a quota's carrier anchor changed (`QuotaCarrierChanged.cause`)."""

    ADOPTED = "adopted"
    """Derived from adopted members: bind, takeover, enabling or replacement."""
    INITIAL = "initial"
    """The first member of a quota without an anchor confirmed."""
    FAILOVER = "failover"
    """A member started because the anchor was unavailable confirmed."""
    RETURN = "return"
    """A return replacement confirmed."""
    REMOVED = "removed"
    """The anchor left the target."""


@dataclass(frozen=True, slots=True)
class QuotaCarrierChanged(Event):
    """A quota with carrier affinity changed its anchor candidate."""

    kind: ClassVar[EventKind] = EventKind.QUOTA_CARRIER_CHANGED
    group: str
    """Group identity."""
    quota: str
    """Quota identity."""
    from_: str | None
    """Previous anchor."""
    to: str | None
    """New anchor; `None` when it left the target."""
    cause: AffinityCause | str
    """Commit point of the change."""
    blocker: str | None
    """For a failover, why the previous anchor was unavailable, as a stable
    name of `ControllerSnapshot.blocked`: `cooling` (a fault's cooldown or a
    direction degradation), `peer_retry`, `refusal_backoff`, `unauthorized`
    or `coverage`."""


@dataclass(frozen=True, slots=True)
class UnknownEvent(Event):
    """An event this binding does not model yet; `detail` is diagnostic text."""

    kind: ClassVar[EventKind] = EventKind.UNKNOWN
    detail: str


_EVENTS: dict[str, type[Event]] = {
    c.kind: c
    for c in (
        PipeAdded,
        PipeJoined,
        PipeSuspect,
        PipeRecovered,
        PipeFailed,
        PipeClosed,
        JoinAuthFailed,
        PipePriorityChanged,
        PipeHold,
        PipeHoldSettled,
        PipeQualityChanged,
        TierSaturation,
        CapacityBelow,
        CapacityRestored,
        GoAwayReceived,
        SessionSuspended,
        SessionResumed,
        ResumeUnattended,
        PipesRetired,
        CarrierCandidate,
        CarrierChosen,
        EpochCommitted,
        EpochDeleted,
        DatagramPathChanged,
        PipeHealthChanged,
        TargetChanged,
        BatchReserved,
        BatchRolledBack,
        DrainCommitted,
        AttemptStarted,
        AttemptFinished,
        QuotaCarrierChanged,
    )
}

_ENUM_FIELDS: dict[str, type[_Enum]] = {
    "half": PipeHalf,
    "source": PrioritySource,
    "carrier": CarrierKind,
    "outcome": CandidateOutcome,
    "cause": AffinityCause,
}


def _event(kind: str, fields: dict[str, Any]) -> Event:
    cls = _EVENTS.get(kind)
    if cls is None:
        return UnknownEvent(fields.get("detail", kind))
    for k, e in _ENUM_FIELDS.items():
        if fields.get(k) is not None:
            fields[k] = _enum_of(e, fields[k])
    if "last" in fields:
        fields["last"] = tuple(fields["last"])
    if "held_by" in fields:
        fields["held_by"] = frozenset(fields["held_by"])
    return cls(**fields)


def _carrier_sample(
    carrier_id: int,
    generation: int,
    direction: Direction,
    source: str,
    sampled_at: int,
    pair: tuple[str, int, int] | None,
) -> CarrierSample:
    counts: TcpSegmentCounters | TcpPacketCounters | QuicCounters | None = None
    if pair is not None:
        kind, sent, lost = pair
        if kind == "tcp_segments":
            counts = TcpSegmentCounters(sent, lost)
        elif kind == "tcp_packets":
            counts = TcpPacketCounters(sent, lost)
        elif kind == "quic":
            counts = QuicCounters(sent, lost)
    return CarrierSample(
        CarrierId(carrier_id),
        generation,
        direction,
        CarrierSource(source),
        sampled_at,
        counts,
    )


def _pipe_stats(fields: dict[str, Any]) -> PipeStats:
    if fields["inbound"] is not None:
        fields["inbound"] = _enum_of(InboundState, fields["inbound"])
    if fields["outbound"] is not None:
        fields["outbound"] = _enum_of(OutboundState, fields["outbound"])
    if fields["carrier"] is not None:
        fields["carrier"] = _enum_of(CarrierKind, fields["carrier"])
    if fields["carrier_sample"] is not None:
        fields["carrier_sample"] = _carrier_sample(*fields["carrier_sample"])
    for k in ("send_priority_source", "standby_source"):
        fields[k] = _enum_of(PrioritySource, fields[k])
    if fields["rtt_source"] is not None:
        fields["rtt_source"] = _enum_of(RttSource, fields["rtt_source"])
    if fields["peer_request"] is not None:
        fields["peer_request"] = PipeRequest(*fields["peer_request"])
    fields["lanes"] = tuple(LaneStats(*lane) for lane in fields["lanes"])
    fields["held_by"] = frozenset(fields["held_by"])
    return PipeStats(**fields)


def _preamble(
    info: bytes | None, tlvs: list[tuple[int, bytes]], pipe_carrier: bool
) -> Preamble:
    return Preamble(info, tuple(Tlv(t, v) for t, v in tlvs), pipe_carrier)


@dataclass(frozen=True, slots=True)
class EpochPolicy:
    """When a multipath session starts an epoch exchange on its own
    (`Config.security.epoch_policy`): after `period` seconds in the stable state
    (one hour by default; `None`: never by time; a carrier lives at most
    twice as long before a new join replaces it), after `joins` joins in the
    epoch (2**16 by default; `None`: never by count), once after the first
    Sealed or Bound pipe of a session whose secret is a TLS exporter's or a
    pre-shared key's, and once after a suspension. `EpochPolicy.MANUAL`
    starts none: only `Session.security.advance_epoch` and `Session.membership.begin_change`
    do. A `period` or `joins` of zero raises `ValueError`."""

    period: float | None = _DEFAULTS["epoch_policy"][0]
    joins: int | None = _DEFAULTS["epoch_policy"][1]
    after_first_pipe: bool = _DEFAULTS["epoch_policy"][2]
    after_resume: bool = _DEFAULTS["epoch_policy"][3]
    MANUAL: ClassVar[EpochPolicy]

    def __post_init__(self) -> None:
        _zmux._check_epoch_policy(self)


EpochPolicy.MANUAL = EpochPolicy(*_DEFAULTS["manual_epoch_policy"])


ShapingScope = Literal["direction"] | Literal["pipe"]
"""Where the instances of a shaping account live: one per session sending
direction, or one per outbound attachment of a pipe."""

ShapingUnitClass = (
    Literal["record"] | Literal["datagram"] | Literal["cover"] | Literal["handshake"]
)
"""The class of a shaped unit, which selects its default charge: the padding
of a record (and a split group), of a native datagram, active cover, and the
optional bytes of a handshake message."""


@dataclass(frozen=True)
class ShapingBalance:
    """A balance account: bytes that leave it for good when spent, refilled up
    to `ceiling`. `ceiling` and `initial` are at most 2**53 and `initial` at most
    `ceiling`, the rates at most 2**43 (`ValueError` otherwise, at
    construction)."""

    ceiling: int
    """The largest balance, in bytes; 0 holds nothing."""
    _: KW_ONLY
    initial: int = 0
    """The balance an instance starts with, once."""
    per_mb: int = 0
    """Added per 10**6 confirmed bytes the account's scope sends of its own."""
    per_sec: int = 0
    """Added per second."""
    gated: bool = False
    """The balance pays only from tranches a machine's `release` moves out of it,
    which expire. A local account is never gated."""

    def __post_init__(self) -> None:
        _zmux._check_shaping_kind(self)


@dataclass(frozen=True, kw_only=True)
class ShapingWindow:
    """A sliding-window account: at most `max(floor_bytes, baseline *
    extra_bytes_ppm / 10**6)` bytes in the last `window_seconds`, the baseline
    being the proved ordinary bytes of its scope in the window; unused allowance
    does not accumulate. The defaults are the built-in budget's. A zero
    `window_seconds`, a ratio above 10**6 or a floor above 2**53 raises
    `ValueError` at construction."""

    window_seconds: int = _DEFAULTS["shaping_lightweight"][0]
    """Number of one-second bins in the window."""
    extra_bytes_ppm: int = _DEFAULTS["shaping_lightweight"][1]
    """Extra bytes per million proved ordinary bytes."""
    floor_bytes: int = _DEFAULTS["shaping_lightweight"][2]
    """Absolute allowance per window, in bytes."""

    def __post_init__(self) -> None:
        _zmux._check_shaping_kind(self)


@dataclass(frozen=True)
class ShapingOpen:
    """An open account: no bound, it only meters what it pays. It pays alone
    in its chain; a local account is never open."""


@dataclass(frozen=True)
class ShapingAccount:
    """A bounded source of bytes for shaping overhead: its `kind` and its
    `scope`. Its name is its key in the `accounts` of a `ShapingBudget` or a
    `ShapingLimits`, `[a-z][a-z0-9_-]{0,31}`."""

    kind: ShapingBalance | ShapingWindow | ShapingOpen
    """How much it can pay."""
    _: KW_ONLY
    scope: ShapingScope = "direction"
    """Where its instances live."""

    def __post_init__(self) -> None:
        _zmux._check_shaping_account(self)


def _count(k: str, v: object) -> None:
    if v is not None and (not isinstance(v, int) or isinstance(v, bool) or v < 0):
        raise ValueError(f"{k} is a non-negative integer")


Placement = (
    Literal["merge_opportunistic"]
    | Literal["standalone"]
    | Literal["merge_next"]
    | Literal["merge_stream_first_frame"]
)
"""Where an active cover intent can be placed."""

_ShapingValue = int | Mapping[str, object]


class _InjectionFields(TypedDict):
    op: Literal["inject"]
    after: NotRequired[_ShapingValue]
    place: NotRequired[Placement]


class _LengthInjection(_InjectionFields):
    len: _ShapingValue


class _TargetInjection(_InjectionFields):
    to: _ShapingValue


class _CancelInjection(TypedDict):
    op: Literal["inject"]
    cancel: Literal[True]


Injection = _LengthInjection | _TargetInjection | _CancelInjection
"""An inject action in declarative shaping JSON. Times are in microseconds and lengths are in bytes."""


class ShapingAccountMeter(TypedDict):
    """What a shaper reads of one account."""

    left: int
    """What the account can pay now; 2**64 - 1 for an open account."""
    consumed: int
    """The proved bytes the account paid."""
    earned: int
    """The confirmed bytes the account's scope sent of its own."""


class ShapingMeters(TypedDict):
    """The session's shaping readings: the accounts of the budget in force on
    the initial pipe, and the proved outbound volume."""

    accounts: dict[str, ShapingAccountMeter]
    """The accounts of the budget in force (`Session.shaping.budget`), by name."""
    stall_left: int
    stall_spent: int
    earned_bytes: int
    """The bytes this endpoint sent of its own: no padding, cover or copies."""
    wire_out: int
    window_out: int


class ShapingAccountStats(TypedDict):
    """The readings of one shaping account, in bytes. A session reports a
    direction account's instance in full, and for a pipe account the sum over
    its attachments without `balance` and `left`; a pipe reports its own pipe
    instances in full, and for a direction account what its units paid."""

    balance: int | None
    """The balance, frozen or not; a window's current allowance."""
    left: int | None
    """What the account can pay now; zero while frozen."""
    credited_bytes: int
    """`initial`, accrual and credits added to the balance."""
    released_bytes: int
    """Bytes moved into tranches of a gated balance."""
    expired_bytes: int
    """Tranche bytes that expired unused."""
    void_bytes: int
    """Balance discarded by a ceiling clamp or at the end of the instance,
    returned bytes above the ceiling, and unproved bytes settled while frozen."""
    reserved_bytes: int
    """Parts in flight not yet proved."""
    consumed_bytes: int
    """Proved bytes the account paid."""
    unresolved_bytes: int
    """Upper estimates kept after unknown terminal results."""
    short_bytes: int
    """Bytes of admitted increments that reached the account in its chain and
    that it passed down the chain."""
    baseline_bytes: int | None
    """A window's proved ordinary bytes in the window."""
    window_bytes: int | None
    """A window's consumed and unresolved bytes in the window."""


class ShapingStats(TypedDict):
    """Account readings and handoff statistics for outbound session shaping."""

    stall_spent: float
    max_added_delay: float
    generation: int
    boundary: Literal["zmux_handoff"]
    """The boundary the byte costs are observed at."""
    precision: Literal["exact", "unavailable"]
    """Whether a window account holds an unresolved estimate in its window;
    a reading, not an admission input."""
    accounts: dict[str, ShapingAccountStats]
    """The readings of the budget's accounts by name, accounts the budget no
    longer defines (frozen) included; a name reads its current account."""
    local_accounts: dict[str, ShapingAccountStats]
    """The readings of the local accounts (`ShapingLimits.accounts`)."""
    clipped_bytes: int
    """Accompanying padding asked less the padding admitted, over the units
    whose charge could not pay all of it."""
    baseline_bytes: int
    """All proved ordinary bytes of the direction."""
    clamped: int
    faults: int
    handshake_unplanned: int
    injection_accepted_bytes: int
    injection_sent_bytes: int
    record_splits: int
    """Optional record boundaries admitted by shaping."""
    record_split_rejected_overhead_limit: int
    """Optional boundaries refused by a window account."""
    injection_accepted_requests: int
    injection_rejected_requests: int
    injection_target_met_requests: int
    injection_rejected_disabled: int
    injection_rejected_rate_limit: int
    injection_rejected_clipped_room: int
    injection_rejected_insufficient_credit: int
    """Cover requests refused because their charge had too little credit."""
    injection_rejected_overhead_limit: int
    runtime_reasons: tuple[int, ...]


@dataclass(frozen=True)
class ShapingRequire:
    """A local account the units of `classes` (`None`: every class) must also
    pay from: each charge those classes use gains a chain of this account
    alone."""

    account: str
    """The local account, a key of `ShapingLimits.accounts`."""
    _: KW_ONLY
    classes: Sequence[ShapingUnitClass] | None = None
    """The classes it applies to, not empty; `None`: all four. Kept in the
    order of `ShapingUnitClass` without repeats, and `None` when it lists all
    four, so that a requirement read back equals the one given."""

    def __post_init__(self) -> None:
        object.__setattr__(self, "classes", _zmux._check_shaping_require(self))


@dataclass(frozen=True, kw_only=True)
class ShapingLimits:
    """Local bounds on shaping (`Config(shaping_limits=...)`), set by the
    application and never sent. They only tighten: `require` adds chains of
    local `accounts` (balances and windows, never open or gated, a name
    space of their own) to the charges of a budget, and a class without a
    charge stays without optional bytes. Durations are seconds. Invalid
    limits raise `ValueError` at construction."""

    no_padding: bool = False
    """No padding at all, on handshakes and injections too."""
    no_pause: bool = False
    """No pause or delay."""
    no_injection: bool = False
    """No injection."""
    max_added_delay: float | None = None
    """A cap on the budget's `max_added_delay`; `None`: none."""
    accounts: Mapping[str, ShapingAccount] = field(default_factory=dict, hash=False)
    """The local accounts, by name; at most 64."""
    require: Sequence[ShapingRequire] = ()
    """Which classes must also pay from which local account."""

    def __post_init__(self) -> None:
        _zmux._check_shaping_limits(self)
        object.__setattr__(self, "accounts", dict(self.accounts))
        object.__setattr__(self, "require", tuple(self.require))


def _freeze_config_value(value: Any) -> Any:
    """Snapshot configuration data while preserving handles and callbacks."""
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_config_value(v) for k, v in value.items()})
    if isinstance(value, tuple):
        return tuple(_freeze_config_value(v) for v in value)
    if isinstance(value, RecordPolicy | ShapingLimits):
        snapshot = copy.copy(value)
        for f in dataclasses.fields(value):
            object.__setattr__(
                snapshot, f.name, _freeze_config_value(getattr(value, f.name))
            )
        return snapshot
    return value


@dataclass(frozen=True, kw_only=True)
class ShapingBudget:
    """What a shaping configuration allows for one sending direction of a
    session (`Config(shaping_budget=...)`, the same for every session; a
    `ShapingBundle` draws one per session), in the names of the configuration
    format: the `accounts`, the `charges` (how an increment pays: every chain
    pays all of it, the accounts of a chain in order) and the default charge
    of each unit class (a class without one has no optional bytes). At most 64
    accounts and 64 charges; an invalid budget raises `ValueError` at
    construction. The mappings are read-only. `ShapingBudget.lightweight()`
    is the built-in one."""

    accounts: Mapping[str, ShapingAccount] = field(hash=False)
    """The accounts, by name."""
    charges: Mapping[str, Sequence[Sequence[str]]] = field(hash=False)
    """The charges by name: chains of account names."""
    defaults: Mapping[ShapingUnitClass, str] = field(hash=False)
    """The default charge of each unit class."""
    max_added_delay: float = _DEFAULTS["shaping_lightweight"][3]
    """Maximum additional local wait of a unit, in seconds (whole microseconds)."""
    no_injection: bool = False
    """The configuration allows no injection."""
    required_gate_wait: float = 0.0
    """Certified worst rate-gate recovery in seconds."""

    def __post_init__(self) -> None:
        _zmux._check_shaping_budget(self)
        object.__setattr__(self, "accounts", _freeze_config_value(self.accounts))
        chains = {k: tuple(tuple(c) for c in v) for k, v in self.charges.items()}
        object.__setattr__(self, "charges", _freeze_config_value(chains))
        object.__setattr__(self, "defaults", _freeze_config_value(self.defaults))

    @classmethod
    def lightweight(cls) -> ShapingBudget:
        """The built-in budget of a direction that configures none: a window
        `ongoing` for records and datagrams, an open account `handshake` for
        handshake messages, no charge for cover (so no injection), and 2 ms of
        added delay."""
        return _zmux._shaping_lightweight()


@dataclass(frozen=True, kw_only=True)
class UnitPlan:
    """The size and timing of one unit written to a carrier. Lengths are bytes on the
    carrier, and `delay` is seconds."""

    pad_to: int = 0
    pad_multiple: int = 0
    pad: int = 0
    delay: float = 0.0


@dataclass(frozen=True, kw_only=True)
class ShapingSizeLimits:
    """Bounds of a shaping definition (`Shaper(limits=...)`);
    each field but `max_slots` is `None` by default, no bound, and a set one
    bounds as it is, 0 allowing none. A definition beyond one raises
    `ValueError`; so does a field that is not a non-negative integer, at
    construction."""

    max_bytes: int | None = None
    """Input bytes."""
    max_machines: int | None = None
    """Machines."""
    max_states: int | None = None
    """States per machine."""
    max_actions: int | None = None
    """Actions per state."""
    max_transitions: int | None = None
    """Transitions per state."""
    max_segments: int | None = None
    """Segments per value or table."""
    max_slots: int | None = _zmux.DEFAULT_MAX_SLOTS
    """Counters and timers of all machines of a candidate together (0
    allows none); `None`: no bound."""

    def __post_init__(self) -> None:
        for k in (
            "max_bytes",
            "max_machines",
            "max_states",
            "max_actions",
            "max_transitions",
            "max_segments",
        ):
            _count(k, getattr(self, k))
        _count("max_slots", self.max_slots)


@dataclass(frozen=True, slots=True, kw_only=True)
class PipeAuth:
    """Join key sources. A deferred PSK is installed later through session.security."""

    psk: bytes | None = field(default=None, repr=False)
    deferred_psk: bool = False
    exporter: bool = False
    end_to_end: bool = False


_LIVENESS: Final[dict[str, Any]] = _DEFAULTS["liveness"]


@dataclass(frozen=True, slots=True, kw_only=True)
class Liveness:
    """A session's liveness settings (`Config.scheduling.liveness`), replaced as a whole
    by assigning `Session.tuning.liveness` (`dataclasses.replace(session.tuning.liveness,
    ...)` changes some). Durations are seconds; invalid values raise
    `ValueError` where they are used.

    `keep_alive_period` (15 s, at least 1; `None` off): QX_PING when idle,
    capped at half the effective idle timeout. `suspect_floor` (0.25 s, at
    least 0.05): the floor of the suspicion timer. `dead_timeout` (`AUTO`,
    derived; `None` turns stall-based failure off: a stalled pipe still
    turns suspect, is avoided, has its data reinjected and is probed, but
    only its carrier's error or end, its drain deadline or its removal fail
    it; else at least 1, any larger value safe): how long a suspect pipe
    stays suspect before it fails. It is off by default on a carrier that
    reports its own failure (`PipeIo.reports_failure`). `standby_probe` (1 s, at least 1; `None` off: standby pipes are
    probed at `probe_interval`). `probe_interval` (`AUTO`; else at least 1;
    `None` turns the idle probes off): how often an idle pipe is probed.
    `AUTO` is half the effective idle timeout (`SessionInfo.idle_timeout`),
    at least 1 s, and 15 s without one: 15 s with the default timeout, and
    rarer once both ends agree on a longer one. A longer interval only
    delays the detection of a pipe that dies while idle. `probe_jitter`
    (0.25, in [0, 1); 0 gives the fixed schedule tests use)."""

    keep_alive_period: float | None = _LIVENESS["keep_alive_period"]
    suspect_floor: float = _LIVENESS["suspect_floor"]
    dead_timeout: float | Auto | None = _LIVENESS["dead_timeout"]
    standby_probe: float | None = _LIVENESS["standby_probe"]
    probe_interval: float | Auto | None = _LIVENESS["probe_interval"]
    probe_jitter: float = _LIVENESS["probe_jitter"]


@dataclass(frozen=True, slots=True, kw_only=True)
class PipeLiveness:
    """A pipe's own liveness settings (`PipeOptions.liveness`, replaced with
    `Pipe.update(liveness=...)`): the `Liveness` fields of the same names
    that apply to one pipe, each `INHERIT` (the default, following the
    session's) or a value; `probe_interval=None` turns the pipe's idle
    probes off. `dead_timeout` `INHERIT` follows the carrier (off on one
    that reports its own failure, `PipeIo.reports_failure`), else the
    session's; `AUTO` (derived), `None` (stall-based failure off) or a
    value override both. Durations are seconds; invalid values raise
    `ValueError` where they are used."""

    suspect_floor: float | Inherit = INHERIT
    dead_timeout: float | Auto | Inherit | None = INHERIT
    probe_interval: float | Inherit | None = INHERIT
    probe_jitter: float | Inherit = INHERIT


@dataclass(frozen=True, slots=True, kw_only=True)
class QualityBand:
    """When to report a pipe's quality (`PipeQualityChanged`): once its
    smoothed RTT moved by more than `rtt` seconds (at least 1 ns), or its delivery
    rate by more than the factor `rate_ratio` (finite, at least 1; 1 reports
    every change), from the last reported values, at most once per
    `min_interval` seconds (at least 1 ns; `None`: no minimum; default
    `DEFAULT_MIN_INTERVAL`, 1 s). A half left at `None` reports nothing; a
    band with both halves `None` is not a band (to report nothing, set the
    session's band to `None`, or a pipe's). An `rtt` or `min_interval` below
    1 ns (zero and negative values included), a `rate_ratio` below 1, and a NaN or infinite value raise
    `ValueError`."""

    rtt: float | None = None
    rate_ratio: float | None = None
    min_interval: float | None = _zmux.DEFAULT_MIN_INTERVAL

    def __post_init__(self) -> None:
        _zmux._check_quality_band(self)


_PIPE_DEFAULTS: Final[dict[str, Any]] = _zmux._pipe_option_defaults()


@dataclass(frozen=True, slots=True, kw_only=True)
class PipeOptions:
    """Every option of a pipe (`Session.add_pipe`, `AttachmentSpec`); durations in
    seconds. Invalid values raise `ValueError` where the options are used.

    Fixed when the pipe is added: `direction` (`Direction.BIDI`), the
    directions the pipe carries; `record_mode` (`INHERIT`:
    `Config.security.record_policy`, else sealed); `key_group` (`INHERIT`: the local
    preference), the key group of the join; `label`, the application's name
    for the pipe (`None`: none); `fate_group` (0: independent), pipes that
    fail together; `hold` (`False`), join the attachment held: its Hello
    carries no first batch and it carries only keep-alive frames until
    released with `Pipe.update(hold=False)`; `NotNegotiatedError` when multipath
    is not in use.

    Changeable on a live pipe with `Pipe.update`: each is `INHERIT`, the
    default, which is the unset setting (`Pipe.update(field=CLEAR)` returns a
    field to it, and `Pipe.options` reads it back as `INHERIT`), or a value.
    `CLEAR` belongs to `Pipe.update`; in a `PipeOptions` it raises
    `TypeError`. `send_priority`, the tier of the local outbound direction,
    lower preferred (`INHERIT`: the peer's request, else 0);
    `receive_priority`, the tier requested for the peer's outbound direction
    (`INHERIT`: 0); `send_standby`, the local outbound direction takes data
    only on failover (`INHERIT`: the peer's request, else available);
    `receive_standby`, asks the peer to do so (`INHERIT`: no); `weight`, its
    share among the pipes of a tier (`INHERIT`: 1; 0 excludes the pipe);
    `probation` (`INHERIT`: the session's; `AUTO`: derived from the pipe's
    RTT; `None` off; else the base in seconds); `liveness` (a `PipeLiveness`,
    each of whose fields is `INHERIT` or a value; `INHERIT`: the session's);
    `quality_band` (a `QualityBand`; `INHERIT`: the session's; `None`: no
    reports for this pipe whatever the session's band is)."""

    return_on_reply: bool = _PIPE_DEFAULTS["return_on_reply"]
    """Return from direct Join after a verified Reply. Use Pipe.wait_joined
    for peer confirmation. The default waits for confirmation before returning."""
    direction: Direction = _PIPE_DEFAULTS["direction"]
    record_mode: RecordMode | str | Inherit = _PIPE_DEFAULTS["record_mode"]
    key_group: KeyGroup | int | Inherit = _PIPE_DEFAULTS["key_group"]
    send_priority: int | Inherit = _PIPE_DEFAULTS["send_priority"]
    receive_priority: int | Inherit = _PIPE_DEFAULTS["receive_priority"]
    send_standby: bool | Inherit = _PIPE_DEFAULTS["send_standby"]
    receive_standby: bool | Inherit = _PIPE_DEFAULTS["receive_standby"]
    weight: int | Inherit = _PIPE_DEFAULTS["weight"]
    probation: float | Auto | Inherit | None = _PIPE_DEFAULTS["probation"]
    liveness: PipeLiveness | Inherit = _PIPE_DEFAULTS["liveness"]
    quality_band: QualityBand | Inherit | None = _PIPE_DEFAULTS["quality_band"]
    label: str | None = _PIPE_DEFAULTS["label"]
    fate_group: int = _PIPE_DEFAULTS["fate_group"]
    hold: bool = _PIPE_DEFAULTS["hold"]

    def __post_init__(self) -> None:
        _zmux._check_pipe_option_sentinels(self)


class Directions(enum.IntFlag):
    """Local sending and receiving directions in a capacity observation."""

    NONE = 0
    SEND = 1
    RECEIVE = 2
    BOTH = SEND | RECEIVE


class DatagramCopyPolicy(_Enum):
    """Requests a single datagram or the session's adaptive replica policy."""

    SINGLE = "single"
    ADAPTIVE = "adaptive"


class DatagramCarrier(_Enum):
    """Chooses whether the datagram may use a reliable carrier."""

    PREFER_NATIVE = "prefer_native"
    REQUIRE_NATIVE = "require_native"


_DATAGRAM: Final[dict[str, Any]] = _DEFAULTS["datagram"]


class DirectionHealth(NamedTuple):
    """Current service state and stability evidence for a local direction."""

    state: str
    reason: str
    since: float | None
    can_carry: bool
    """Whether the direction can provide service in this observation."""
    proof_kind: str | None
    settled: bool
    evidence: DirectionEvidence | None
    """The service generation and its start, including on a health event."""


class DirectionEvidence(NamedTuple):
    """Sequence and monotonic start time of a directional service interval."""

    generation: int
    since: float


class PipeHealth(NamedTuple):
    """Committed health of an attachment, including explicitly absent directions."""

    seq: int
    send: DirectionHealth
    receive: DirectionHealth
    peer_attached: bool
    joined_at: float | None
    attached_at: float | None
    send_evidence: DirectionEvidence | None
    receive_evidence: DirectionEvidence | None
    eligible_for_new_data: bool
    """Whether the outbound path can be scheduled for new data. A temporary
    scheduling penalty can clear this flag while `send.can_carry` stays true."""
    since_join: float
    failure: str | None
    settled: bool


class CarrierFailure(NamedTuple):
    """A physical connection failure committed by the session."""

    connection: int
    round: int
    kind: str
    retry_after: float | None
    at: float
    retry_at: float | None


class PipeHealthChange(NamedTuple):
    """One directional service transition with its before and after evidence.

    Scheduling penalties can change the current snapshot's eligibility while
    leaving the service generation intact. A sequence gap calls for a fresh
    health snapshot.
    """

    seq: int
    pipe: int
    half: PipeHalf
    before: DirectionHealth
    after: DirectionHealth
    reason: str
    at: float
    since_join: float
    failure: str | None
    physical_failure: CarrierFailure | None


class CarrierLoss(NamedTuple):
    """Paired counters for an actual carrier connection and observation interval."""

    connection: int
    generation: int
    source: CarrierSource
    unit: str
    since: float
    at: float
    sent: int
    lost: int


class CarrierHalfSource(NamedTuple):
    """Immutable attribution for one carrier half. An adapter supplies connection identity."""

    connection: int | None = None
    kind: CarrierKind | str | None = None
    route: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class CarrierHalfAttribution:
    """Host-provided kind and route for a carrier half."""

    kind: CarrierKind | str | None = None
    """The kind of this half's carrier."""
    route: str | None = None
    """The host's route identifier for this half."""


class HalfTotals(NamedTuple):
    """Complete records and known partial bytes in one directional source segment."""

    source: CarrierHalfSource
    bytes: int
    records: int
    active_complete_record_bytes: int
    retired_complete_record_bytes: int
    partial_bytes: int
    imprecise: bool


class PipeAccounting(NamedTuple):
    """Record accounting of both halves, including retired lanes."""

    pipe: int
    send: tuple[HalfTotals, ...]
    receive: tuple[HalfTotals, ...]


class JoinFirstBatch(NamedTuple):
    """Structure of the authenticated batch, before flow control and stream checks."""

    encoded_bytes: int
    stream_frames: int
    stream_bytes: int
    malformed: bool


class JoinAuthorization(NamedTuple):
    """Authenticated Join facts captured before any state from this Join is committed."""

    session: int
    auth_generation: int
    join_epoch: int
    pipe_id: int
    direction: Direction
    record_mode: RecordMode
    carrier_kind: CarrierKind | str | None
    send: CarrierHalfSource
    receive: CarrierHalfSource
    principal: object | None
    admitted: object | None
    first_batch: JoinFirstBatch


class Cooldown(NamedTuple):
    """One active retry decision with nominal and sampled waits in seconds."""

    reason: str | None
    started_at: float | None
    nominal_wait: float
    sampled_wait: float | None
    retry_at: float
    remaining: float


class RetryMetrics(NamedTuple):
    """Candidate retry pacing and counters. Durations are in seconds."""

    attempted_starts: int
    recovery_nominal: float
    recovery_sampled: float
    recovery_retry_at: float | None
    faults: int
    suppressions: Mapping[str, int]
    """Blocked start opportunities by reason, keyed by the stable names of
    `ControllerSnapshot.blocked`, such as `cooling`, `in_flight` or
    `candidate_avoided`."""
    elapsed: float | None
    remaining: float
    in_flight: bool
    """Whether an attempt holds the key's in-flight token."""


class CarrierMeasurementSource(_Enum):
    """How the cache acquired a performance sample."""

    PROTOCOL = "protocol"
    """Observed on an attached member."""

    HOST_REPORT = "host_report"
    """Reported through a registered host source."""


class CarrierMeasurement(NamedTuple):
    """One performance sample with its original age and effective validity in seconds.

    The source is unknown for an imported sample. A sample with
    `age >= valid_for` has expired.
    """

    value: float
    age: float
    valid_for: float
    source: CarrierMeasurementSource | None


class CarrierScore(NamedTuple):
    """Current carrier score, decayed sample weights and local cooldown.

    `age` is the age of the scoring history in seconds, when known.
    `rtt.value` is in seconds and `rate.value` in bytes per second.
    """

    score: float
    reliability: float
    """Smoothed handshake success times stability squared, before ranking factors."""
    attempts: int
    weight: float
    success_weight: float
    window_survived: float
    short_drops: float
    post_window_faults: float
    age: float | None
    cooldown: Cooldown | None
    post_window_seconds: float
    rtt: CarrierMeasurement | None
    rate: CarrierMeasurement | None
    cooldown_level: int
    """Committed cooldown rounds since the last health reset, including
    after the cooldown expired."""


@dataclass(frozen=True, slots=True)
class ActivePoint:
    """An accepted pipe that is attached and has no engine I/O released yet,
    as `Config.hooks.before_active` receives it."""

    session: SessionId
    """The local session."""
    pipe: PipeId
    """The pipe."""
    bootstrap: bool
    """The first pipe of a new session (responder), not a Join."""
    admitted: object | None
    """The carrier's admitted value, the object `Pipe.admitted` returns
    (split carrier: the upstream half)."""
    cancel: _zmux.ActiveCancel
    """Fires when the session ends or `before_active_timeout` passes."""


@dataclass(frozen=True, slots=True)
class InboundJoin:
    """The terminal result of one inbound Join that passed `authorize_join`,
    as `Config.hooks.inbound_join` receives it."""

    pipe: PipeId
    """The Hello's pipe."""
    admitted: object | None
    """The carrier's admitted value, the object the authorization saw."""
    error: BaseException | None
    """`None` once the pipe is attached and released, else why it ended."""


class CarrierCacheStats(NamedTuple):
    """The resident-entry counters of a `CarrierCache`."""

    entries: int
    """Resident entries."""
    pinned: int
    """Entries that cannot be evicted now: an attempt in flight, a recovery
    demand or a healthy member holds them."""
    evictions: int
    """Entries removed by the `max_entries` bound."""
    import_truncated: int
    """Imported rows skipped because they would be evicted at once."""


class DatagramPath(NamedTuple):
    """Current original-copy payload and native channel bounds in bytes."""

    path_payload: int | None
    native_payload: int | None
    native_room: int | None


class DatagramDrop(_Enum):
    """Why the sender dropped an original datagram."""

    NO_NATIVE_PATH = "no_native_path"
    QUEUE_OVERFLOW = "queue_overflow"
    LIMITER = "limiter"
    CODEL = "codel"
    DEADLINE = "deadline"
    SEQUENCE_EXHAUSTED = "sequence_exhausted"
    CLOSED_FLOW = "closed_flow"
    SIZE = "size"
    CARRIER_REJECTED = "carrier_rejected"
    CARRIER_CANCELLED = "carrier_cancelled"


class DatagramDrops(NamedTuple):
    """Original datagrams dropped locally, grouped by cause."""

    no_native_path: int
    queue_overflow: int
    limiter: int
    codel: int
    deadline: int
    sequence_exhausted: int
    closed_flow: int
    size: int
    carrier_rejected: int
    carrier_cancelled: int


class DatagramReplicaDegradation(NamedTuple):
    """Extra copies that could not be sent."""

    budget: int
    no_eligible_pipe: int
    fate: int
    size: int
    deadline: int
    carrier_rejected: int
    carrier_cancelled: int


class DatagramDispatchStats(NamedTuple):
    """Original and replica dispatch and handoff counts for one representation."""

    originals: int
    original_bytes: int
    originals_accepted: int
    original_bytes_accepted: int
    originals_failed: int
    replicas: int
    replica_bytes: int
    replicas_accepted: int
    replica_bytes_accepted: int
    replicas_failed: int


class DatagramStats(NamedTuple):
    """Datagram drops, replica degradation, handoffs and deduplication counts."""

    receive_drops: DatagramDrops
    """Inbound drops by cause, including queue and memory overflow."""
    duplicates_dropped: int
    stale_dropped: int
    drops: DatagramDrops
    """Originals dropped in datagram form."""
    capsules_sent: int
    """Packet-stream capsules committed to their stream's send buffer."""
    capsule_bytes_sent: int
    """Payload bytes of `capsules_sent`, without capsule headers."""
    capsules_dropped_send: DatagramDrops
    """Packet-stream capsules dropped before their commit, by reason
    (`queue_overflow`, `deadline`, `closed_flow`); never also in `drops`."""
    replica_degradation: DatagramReplicaDegradation
    record: DatagramDispatchStats
    native: DatagramDispatchStats


class DatagramEvidenceSource(_Enum):
    """Source of a datagram path timing measurement."""

    DATAGRAM_ACK = "DatagramAck"


class DatagramFeedback(NamedTuple):
    """Bounded evidence for one outgoing pipe and carrier mode.

    Report RTT includes the return path. Missing or expired reports leave
    forward loss unknown. Times and durations use monotonic seconds.
    """

    tracking: int
    awaiting: int
    arrived: int
    expired: int
    report_rtt: float | None
    report_variation: float | None
    sampled_at: float | None
    sample_age: float | None
    samples: int
    sample_source: DatagramEvidenceSource | str | None


class DatagramArrivals(NamedTuple):
    """Reportable frames and payload bytes before deduplication and delivery."""

    frames: int
    bytes: int
    last_at: float


class MemberSnapshot(NamedTuple):
    """Current membership and confirmed directional coverage."""

    id: int
    candidate: str | None
    expected: Directions
    pipes: tuple[int, ...]
    covered: Directions
    stable: Directions
    complete: bool
    held: tuple[int, ...]
    """Its held attachments: joined and probed, covering no direction."""
    kept: bool
    """The controller counts the member but does not retire it
    (`MemberClaim.keep`)."""


class AttemptCause(_Enum):
    """Why the controller or application opened a carrier."""

    INITIAL = "Initial"
    MANUAL = "Manual"
    RECOVERY = "Recovery"
    TARGET = "Target"
    REPLACE = "replace"


@dataclass(frozen=True, slots=True, kw_only=True)
class OpenRequest:
    """Open a duplex pipe by default. A private request transfers the connection to the pipe.

    HTTP/2 also accepts split bootstrap and directional requests. Capacity
    openers receive the attempt, cause, reserved layout and monotonic deadline.
    An explicit credential overrides the connection setting. A credential
    supplied by the opener is the fallback when neither is set.
    """

    attempt: int = 0
    cause: AttemptCause = AttemptCause.INITIAL
    need: Directions = Directions.BOTH
    stage: str = "Bootstrap"
    layout: tuple[AttachmentSpec, ...] = ()
    deadline: float = math.inf
    credential: CarrierCredential | _zmux.PrefixAuth | None = field(
        default=None, repr=False, compare=False
    )
    direction: Direction = field(default=Direction.BIDI, kw_only=True)
    split: bool = field(default=False, kw_only=True)
    private: bool = field(default=False, kw_only=True)


class AttemptResult(NamedTuple):
    """Terminal state, assigned attachments and their final accounting tickets."""

    id: int
    generation: int | None
    """The originating controller binding for managed work."""
    batch: int
    """The session-local capacity batch identifier."""
    reason: str
    error: BaseException | None
    open_error: BaseException | None
    member: int | None
    pipes: tuple[int, ...]
    tickets: tuple[_zmux.AccountingTicket, ...]


class AttemptSnapshot(NamedTuple):
    """Current progress and the retained terminal result, if any."""

    id: int
    cause: AttemptCause
    need: Directions
    candidate: str | None
    member: int
    pipes: tuple[int, ...]
    replied: tuple[int, ...]
    confirmed: tuple[int, ...]
    started: float | None
    ended: float | None
    result: AttemptResult | None
    generation: int | None
    """The originating controller binding for managed work."""
    batch: int
    """The session-local capacity batch identifier."""


class QuotaDeficit(NamedTuple):
    """Count of missing complete members in a target quota."""

    group: str
    quota: str
    missing: int


class QuotaAffinityView(NamedTuple):
    """Affinity state of one quota in a controller snapshot."""

    group: str
    quota: str
    anchor: str | None
    """Current anchor candidate."""
    return_candidate: str | None
    """Best-ranked candidate ahead of the anchor that passes the score gate."""
    return_eligible_at: float | None
    """Monotonic time at which the return candidate satisfies the hold, when known."""
    blocked: str | None
    """Why starts on the anchor are currently held back, if they are: a candidate
    stable name of `ControllerSnapshot.blocked`, such as `cooling`, `peer_retry`
    or `in_flight`."""


class AffinitySwitches(NamedTuple):
    """Anchor changes counted by cause; adoption and initial choices are not counted."""

    failover: int = 0
    returned: int = 0
    removed: int = 0

    def get(self, cause: AffinityCause | str) -> int:
        """The count for one cause; zero for `adopted` and `initial`."""
        match AffinityCause(cause):
            case AffinityCause.FAILOVER:
                return self.failover
            case AffinityCause.RETURN:
                return self.returned
            case AffinityCause.REMOVED:
                return self.removed
            case _:
                return 0


class ChangeResult(NamedTuple):
    """Committed retirement identities and the resulting capacity observation."""

    draining: tuple[int, ...]
    capacity: CapacitySnapshot


class ReplacementState(NamedTuple):
    """The controller's current disposition of one member in a replacement intent."""

    intent: str
    """Stable identity of the replacement intent."""
    member: int
    """ID of the original member."""
    outcome: str
    """Current disposition, typically pending, done or abandoned."""
    reason: str
    """Reason, such as present, draining, awaiting_coverage, retired or gone."""


class QuotaRoles(NamedTuple):
    """Primary and standby members of one quota with a primary percent."""

    group: str
    quota: str
    primary_percent: int
    primary: tuple[int, ...]
    """Members that carry traffic, in member ID order."""
    standby: tuple[int, ...]
    """Members whose every direction is standby, in member ID order."""


class ControllerSnapshot(NamedTuple):
    """The controller's latest committed plan and associated core observation.

    A takeover snapshot identifies the previous binding in `predecessor`.
    `capacity.covered` and `capacity.stable` describe service observed at
    the same commit as `paths` and `members`.
    """

    generation: int
    predecessor: int | None
    revision: int
    capacity: CapacitySnapshot
    members: tuple[MemberSnapshot, ...]
    paths: tuple[_zmux.ControllerPath, ...]
    deficits: tuple[QuotaDeficit, ...]
    attempts: tuple[int, ...]
    last_attempt: AttemptResult | None
    blocked: str | None
    """Why the controller is held back, as a stable name: `blocked_capacity`,
    `blocked_execution`, `blocked_cleanup`, `queue_full`, `no_join_capacity`,
    `unauthorized`, `no_eligible_candidate`, `candidate_avoided`, `cooling`,
    `recovery_wait`, `peer_retry`, `refusal_backoff`, `dial_after`, `in_flight`,
    `confirmation`, `stability`, `coverage`, `epoch`, `stale_target`,
    `stale_decision`, `deadline` or `owner_closed`."""
    next_retry: float | None
    host_calls_in_flight: int
    """Opener slots still charged to this binding."""
    cleanup_in_flight: int
    """Attachment cleanup permits still charged to this binding."""
    domain_openers: int
    """Opener slots charged across the controller domain."""
    domain_cleanup: int
    """Attachment cleanup permits charged across the controller domain."""
    affinity: tuple[QuotaAffinityView, ...] = ()
    """Quotas with carrier affinity, in group and quota order."""
    affinity_switches: AffinitySwitches = AffinitySwitches()
    """Anchor changes of this binding, by cause."""
    replacements: tuple[ReplacementState, ...] = ()
    """Current replacement outcomes, in intent and member order."""
    roles: tuple[QuotaRoles, ...] = ()
    """Roles last applied to quotas with a primary percent, in group and
    quota order."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AccountingPolicy:
    """Opt-in final and live record accounting."""

    enabled: bool = False
    """Whether to publish live totals and final accounting tickets."""
    source_limit: int = 0
    """Distinct sources allowed per attachment. Zero allows any number.
    A positive budget rejects an attachment or source change that exceeds it."""
    strict: bool = False
    """Reject active carrier halves without a source attribution."""


@dataclass(frozen=True, slots=True, kw_only=True)
class CarrierObservation:
    """Original monotonic sample time, lifetime and protocol performance evidence.

    RTT is in seconds. ``None`` means no RTT sample; ``0.0`` is a measured RTT.
    """

    at: float | None = None
    duration: float = 0.0
    rtt: float | None = None
    rate: int = 0
    valid_for: float = 0.0


@dataclass(frozen=True, slots=True, kw_only=True)
class CapacityLimits:
    """Local attachment and carrier limits."""

    steady_attachments: int = _DEFAULTS["steady_attachments"]
    join_headroom: int = _DEFAULTS["join_headroom"]
    local_carriers: int | None = _DEFAULTS["local_carriers"]
    pending_peer_joins: int = _DEFAULTS["pending_peer_joins"]
    recovery_burst: int = _DEFAULTS["recovery_burst"]


@dataclass(frozen=True, slots=True, kw_only=True)
class CapacitySnapshot:
    """An atomic observation of session limits, reservations and coverage."""

    observed: int
    reserved_attachments: int
    policy_revision: int
    auth_generation: int
    protocol_envelope: int
    local_carrier_limit: int
    local_attachments: int
    peer_attachments: int
    pending_peer_joins: int
    peer_retry_at: float | None
    authorizing_peer_joins: int
    local_carriers: int
    limits: CapacityLimits
    required: Directions
    covered: Directions
    stable: Directions
    members: tuple[MemberSnapshot, ...] = ()
    held_attachments: int
    """Held attachments, counted apart: they cover no direction."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SessionPolicy:
    """Versioned local limits and authenticated Join authorization."""

    revision: int = _DEFAULTS["revision"]
    limits: CapacityLimits = CapacityLimits()
    authorize_join: Callable[[JoinAuthorization], bool | Awaitable[bool]] | None = (
        field(default=None, compare=False, repr=False)
    )
    """The callback for subsequent inbound Joins."""
    revoke_join_authorization: bool = False
    """On policy installation, advance the authorization generation and
    revoke previously authorized inbound attachments."""
    join_source_routes: tuple[str, ...] | None = None
    candidate_exclusions: tuple[tuple[str, Directions], ...] = ()
    stability_hold: float = _DEFAULTS["stability_hold"]
    """Continuous health required after liveness proof, in seconds."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PathPreference:
    """Tier, standby flag and relative weight for one local direction."""

    tier: int = 0
    standby: bool = False
    weight: int = 1


@dataclass(frozen=True, slots=True)
class TargetCandidate:
    """A registered candidate and optional per-direction scheduling preferences."""

    id: str
    send: PathPreference | None = field(default=None, kw_only=True)
    receive: PathPreference | None = field(default=None, kw_only=True)


@dataclass(frozen=True, slots=True)
class ReturnHold:
    """How long a better-ranked candidate must stay free of faults before a
    quota with affinity returns to it. Build it with `after` or `never`."""

    seconds: float | None
    """The hold in seconds, or `None` to never return automatically."""

    def __post_init__(self) -> None:
        if self.seconds is not None and not self.seconds >= 0:
            raise ValueError("return hold must be a non-negative number of seconds")

    @staticmethod
    def after(hold: float | timedelta) -> ReturnHold:
        """Return once `hold` (seconds or a `timedelta`) has passed since the
        candidate's last fault or ordinary retry time; zero leaves only the
        score gate."""
        if isinstance(hold, timedelta):
            hold = hold.total_seconds()
        return ReturnHold(float(hold))

    @staticmethod
    def never() -> ReturnHold:
        """Never return automatically: the quota changes carrier only when its
        anchor becomes unavailable."""
        return ReturnHold(None)


@dataclass(frozen=True, slots=True, kw_only=True)
class QuotaAffinity:
    """Keeps a quota on one carrier candidate at a time.

    Starts waiting behind the anchor's open attempt count as in-flight
    suppressions once per attempt; a count raised mid-attempt is counted at
    the next attempt.
    """

    DEFAULT_RETURN_HOLD: ClassVar[float] = 600.0
    """Default return hold in seconds, equal to the cooldown's healthy reset."""

    return_hold: ReturnHold | None = None
    """Return hysteresis. `None` selects `DEFAULT_RETURN_HOLD`; only
    `ReturnHold.never()` disables automatic return."""

    def effective_return_hold(self) -> float | None:
        """The effective hold in seconds, or `None` when return is disabled."""
        if self.return_hold is None:
            return self.DEFAULT_RETURN_HOLD
        return self.return_hold.seconds


@dataclass(frozen=True, slots=True)
class MemberQuota:
    """Desired number of complete members with interchangeable candidates."""

    id: str
    count: int = field(kw_only=True)
    directions: Directions = field(kw_only=True)
    candidates: tuple[TargetCandidate, ...] = field(kw_only=True)
    affinity: QuotaAffinity | None = field(default=None, kw_only=True)
    """Carrier affinity; `None` leaves it off."""
    primary_percent: int = field(default=0, kw_only=True)
    """Percent of the quota's matched members that are primary, at least
    one; the others are standby. Zero turns the ratio off."""

    def __post_init__(self) -> None:
        if not 0 <= self.primary_percent <= 100:
            raise ValueError("primary_percent must be in 0..100")


@dataclass(frozen=True, slots=True, kw_only=True)
class RotationPolicy:
    """Age or record-byte thresholds for replacing complete members."""

    max_age: float | None = None
    send_bytes: int | None = None
    receive_bytes: int | None = None


@dataclass(frozen=True, slots=True)
class GroupTarget:
    """A named group of quotas that replaces one member at a time."""

    id: str
    quotas: tuple[MemberQuota, ...] = field(kw_only=True)
    rotation: RotationPolicy = field(default=RotationPolicy(), kw_only=True)
    max_replace_batch: int | None = field(default=None, kw_only=True)
    """Maximum logical members in a replacement batch. None selects one."""


@dataclass(frozen=True, slots=True)
class CandidateAvoidance:
    """An exclusion of a registered candidate for one replacement intent."""

    candidate: str
    """ID of the candidate to exclude."""
    until: float | None = field(default=None, kw_only=True)
    """Expiry in `time.monotonic()` seconds. None lasts while the intent is pending."""


@dataclass(frozen=True, slots=True)
class ReplaceIntent:
    """Requests make-before-break replacement of a set of existing members."""

    id: str
    members: tuple[int, ...] = field(kw_only=True)
    min_epoch: int = field(default=0, kw_only=True)
    observations: tuple[_zmux.QualityReference, ...] = field(default=(), kw_only=True)
    """Original path observations relied on for the replacement
    (`ControllerPath.quality_reference`), on the outbound or the inbound
    direction."""
    avoid: tuple[CandidateAvoidance, ...] = field(default=(), kw_only=True)
    """Candidates excluded from this replacement while their exclusions are active."""


@dataclass(frozen=True, slots=True)
class MemberClaim:
    """Pipes the controller did not open that together form one member of a
    candidate: the session's first pipe or pipes the host added
    (`SessionController.manage`, `SessionController.take_over`,
    `SessionControl.claim`).

    The carrier kind (`PipeIo.carrier_kind`) and variant of every pipe are the
    candidate's, and the directions of the pipes match its layout one to one. The pipes are whole
    members without a candidate, confirmed, available and not draining, that
    no unfinished capacity change added or is going to drain. The peer's
    pipes belong to the peer; the first pipe can be claimed at both ends.
    Claiming exactly one member that already has this candidate, whoever
    opened it, only sets its `keep`.

    Several pipes become one member with the lowest of their member IDs. From
    then on the controller treats it as one it opened itself: it fills
    quotas, rotates, and drains when the target no longer wants it, unless
    it is kept. The candidate and `keep` belong to the member: they stay when
    the binding is released or taken over, until `SessionControl.unclaim`."""

    candidate: str
    """ID of the registered candidate."""
    pipes: tuple[int, ...]
    """IDs of all the member's pipes (`Pipe.id`)."""
    keep: bool = False
    """Leaves the retirement of the member to the host. The member counts
    toward the quotas, which take kept members before others, but the
    controller does not drain it: not beyond the quotas, not for a target
    that no longer wants it, and not in a rotation, an upgrade or a change of
    carrier. The host retires it with a capacity change, a `ReplaceIntent`
    that names it, or by closing its pipes."""


class CandidateEligibility(_Enum):
    """A host's assessment of one candidate in one local direction."""

    UNKNOWN = "unknown"
    """No assessment: clears evidence-based degradation and keeps an accepted
    end time."""
    HEALTHY = "healthy"
    """Clears the direction's degradation and its end time."""
    DEGRADED = "degraded"
    """Degraded until `CandidateQualification.until`, or, without one, for as
    long as the evidence is valid. An accepted end time outlives the
    attachment and its evidence."""


@dataclass(frozen=True, slots=True)
class CandidateQualification:
    """One candidate direction's assessment and the evidence it rests on."""

    candidate: str
    """ID of a registered candidate."""
    direction: Directions
    """`Directions.SEND` or `Directions.RECEIVE`, the direction of `reference`."""
    state: CandidateEligibility
    reference: _zmux.QualityReference | None = field(default=None, kw_only=True)
    """Current evidence from an attachment of `candidate`
    (`ControllerPath.quality_reference`); required unless `state` is
    `UNKNOWN`. It must expire (`valid_until` set): evidence without a
    validity, such as `health`, is not current, and the update raises
    SessionControllerError."""
    until: float | None = field(default=None, kw_only=True)
    """End of a `DEGRADED` state in `time.monotonic()` seconds; only `DEGRADED`
    takes one."""


@dataclass(frozen=True, slots=True)
class EligibilityUpdate:
    """Every qualification of a controller binding, replacing the earlier ones
    (`SessionControl.update_eligibility`). Within one `generation` the
    `sequence` strictly increases; a new generation clears every earlier
    fact, end times included, and may restart the sequence. Both are
    positive."""

    generation: int
    sequence: int
    qualifications: tuple[CandidateQualification, ...] = field(default=(), kw_only=True)
    """The assessments; an omitted candidate direction is unknown."""


@dataclass(frozen=True, slots=True)
class SessionTarget:
    """A revision of the desired member composition and explicit replacements."""

    revision: int = 0
    groups: tuple[GroupTarget, ...] = field(default=(), kw_only=True)
    replace: tuple[ReplaceIntent, ...] = field(default=(), kw_only=True)
    credential: CarrierCredential | _zmux.PrefixAuth | None = field(
        default=None, repr=False, compare=False, kw_only=True
    )


@dataclass(frozen=True, slots=True)
class AttachmentSpec:
    """One carrier's expected local directions and Join options."""

    directions: Directions
    options: PipeOptions = field(default=PipeOptions(), kw_only=True)


@dataclass(frozen=True, slots=True)
class MemberSpec:
    """The exact attachment layout of a complete new member."""

    attachments: tuple[AttachmentSpec, ...]
    candidate: str | None = field(default=None, kw_only=True)


@dataclass(frozen=True, slots=True, kw_only=True)
class ChangeRequest:
    """A capacity transaction based on a session observation."""

    policy_revision: int
    observed: int
    timeout: float = 0
    add: tuple[MemberSpec, ...] = ()
    drain: tuple[int, ...] = ()
    min_epoch: int = 0
    credential: CarrierCredential | _zmux.PrefixAuth | None = field(
        default=None, repr=False, compare=False, kw_only=True
    )


@dataclass(frozen=True, slots=True)
class Duplicate:
    """Requests the given total copies, subject to the session's send budget."""

    count: int


@dataclass(frozen=True, slots=True)
class DatagramDeadline:
    """An absolute local monotonic deadline, in seconds."""

    at: float


@dataclass(frozen=True, slots=True, kw_only=True)
class DatagramSendOptions:
    """Local send overrides. A duration is a hop-local TTL. None explicitly clears the deadline."""

    copies: DatagramCopyPolicy | Duplicate | Literal["single", "adaptive"] | None = None
    urgent: bool | None = None
    independent_fate: bool | None = None
    deadline: float | DatagramDeadline | Inherit | None = INHERIT
    carrier: DatagramCarrier | Literal["prefer_native", "require_native"] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class DatagramConfig:
    """Outgoing datagram defaults and queue bounds, plus the receive deduplication window.

    `stream_receive_bytes` bounds the payload bytes held for one stream in each
    direction (512 KiB; 0 is the default; `None` is unlimited). Session
    datagrams are sent at the fixed urgency 3."""

    queue_delay: float | None = _DEFAULTS["datagram_queue_delay"]
    receive_bytes: int = _DEFAULTS["datagram_receive_bytes"]
    receive_queue: int = _DEFAULTS["datagram_receive_queue"]
    send_bytes: int = _DEFAULTS["datagram_send_bytes"]
    send_queue: int = _DEFAULTS["datagram_send_queue"]
    stream_queue: int | None = _DEFAULTS["datagram_stream_queue"]
    dedup_window: int = _DATAGRAM["dedup_window"]
    stream_receive_bytes: int | None = _DATAGRAM["stream_receive_bytes"]
    hold_packets: int | None = _DATAGRAM["hold_packets"]
    hold_time: float | None = _DATAGRAM["hold_time"]
    copy_limit: int = _DATAGRAM["copy_limit"]
    copy_budget_percent: int = _DATAGRAM["copy_budget_percent"]
    replica_standby: bool = _DATAGRAM["replica_standby"]
    defaults: DatagramSendOptions = DatagramSendOptions()


@dataclass(frozen=True, slots=True)
class Backoff:
    """An exponential retry wait with nominal bounds and optional jitter on either side."""

    min: float = _zmux.DEFAULT_MIN_BACKOFF
    max: float = field(default=_zmux.DEFAULT_MAX_BACKOFF, kw_only=True)
    jitter: float = field(default=_zmux.DEFAULT_BACKOFF_JITTER, kw_only=True)
    jitter_up: float = field(default=0.0, kw_only=True)


@dataclass(frozen=True, slots=True, kw_only=True)
class CapacityFloor:
    """The floor under the session's outbound capacity in bytes per second:
    `CapacityBelow` once below `rate` (at least 1), `CapacityRestored` once
    back at `rate * recovery_ratio` or more (a finite number of at least 1;
    1 is no hysteresis; default `DEFAULT_RECOVERY_RATIO`, 1.25). A zero
    `rate`, a `recovery_ratio` below 1 (0 included), and a NaN or infinite
    one raise `ValueError`."""

    rate: int
    recovery_ratio: float = _zmux.DEFAULT_RECOVERY_RATIO

    def __post_init__(self) -> None:
        if self.rate < 1:
            raise ValueError("rate is at least 1 byte per second")
        if not 1 <= self.recovery_ratio < math.inf:
            raise ValueError("recovery_ratio is a finite number of at least 1")


SpliceKind = Literal["stream"] | Literal["capsule"] | Literal["datagram"]
"""The shape of a splice input."""

SpliceRoute = Literal["a_to_b"] | Literal["b_to_a"]
"""The direction that owns a splice input."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SpliceMeta:
    """Snapshot of an input's metadata at admission."""

    route: SpliceRoute
    """Direction that admitted the input."""
    kind: SpliceKind
    """Input shape."""
    capsule_type: int | None
    """Protocol Type of a reliable capsule."""
    context: int | None
    """Context ID of a datagram or DATAGRAM capsule."""
    sequence: int
    """Direction-local input sequence."""
    generation: int
    """Hook generation at admission."""
    source_offset: int | None
    """Offset of the original reliable input, if applicable."""
    injected: bool
    """Whether the input came from the local control channel."""
    source_stream: int | None
    """Source hop's Stream ID, if assigned."""
    target_stream: int | None
    """Target hop's Stream ID, if assigned."""
    replayable: bool
    """Whether the source can carry replayable data."""
    preamble: Preamble
    """The inbound stream's opening metadata."""
    label: str
    """The application-supplied route label."""


class SpliceHook(Protocol):
    """A synchronous chain step on the splice's asyncio event loop."""

    def __call__(self, unit: SpliceUnit, /) -> SpliceDecision:
        """Inspect the group and decide how it proceeds."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class SpliceHooks:
    """One direction's hook chains. Entries run in tuple order."""

    stream: tuple[SpliceHook, ...] = ()
    """Steps for reliable byte blocks in byte mode."""
    capsule: tuple[SpliceHook, ...] = ()
    """Steps for complete reliable capsules in packet mode."""
    datagram: tuple[SpliceHook, ...] = ()
    """Steps for stream datagrams in either mode."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SpliceLimits:
    """Per-direction budgets for a controlled splice. None selects a size-derived
    default for byte budgets. Waits are measured from first admission."""

    group_bytes: int | None = None
    """Maximum logical bytes per group including capsule headers."""
    group_backing_bytes: int | None = None
    """Maximum distinct backing capacity per group."""
    descriptors: int | None = None
    """Maximum payload fragments per unit or group."""
    queue_items: int | None = None
    """Maximum pending items per direction."""
    queue_bytes: int | None = None
    """Maximum distinct backing capacity per direction."""
    reliable_cleanup_slots: int | None = None
    """Maximum in-flight reliable limiter acquisitions per direction."""
    datagram_cleanup_slots: int | None = None
    """Maximum in-flight datagram limiter acquisitions per direction."""
    datagram_delay: bool = False
    """Allow hooks to defer datagrams."""
    wait_cap: float | None = 0
    """Safety cap in seconds. Zero selects the default and None disables it."""


class SpliceSample(NamedTuple):
    """A sampled input from a diagnostic mirror."""

    kind: SpliceKind
    """Input shape."""
    capsule_type: int | None
    """Protocol Type of a reliable capsule."""
    context: int | None
    """Context ID of a datagram or DATAGRAM capsule."""
    sequence: int
    """Direction-local input sequence."""
    generation: int
    """Hook generation at admission."""
    prefix: bytes | memoryview
    """Captured prefix of the input payload."""


class Limiter(Protocol):
    """A rate limiter of a splice direction (`zmux.splice(a_to_b=...)`),
    reserve then refund, in bytes. `acquire(min, max)` waits until it can
    grant and takes and returns n bytes, `min <= n <= max`; `try_acquire(min,
    max)` does the same without waiting, or returns 0 with nothing taken;
    `refund(n)` gives back unused bytes, including prepaid bytes that lose
    their final local carrier opportunity. The binding calls the acquire methods
    with `1 <= min <= max`. An empty datagram passes without a limiter call.
    `(n, n)` asks for a whole capsule or
    datagram. If the limiter cannot grant that amount, `acquire` raises and
    `try_acquire` returns 0.

    Each runs on the splice's event loop and must allow the loop to make
    progress. A plain method can also supply an immediate `acquire` result.
    `try_acquire` decides the current datagram. The parameters are
    positional-only.

    A limiter that fails is reported as unraisable: an `acquire` that raises
    or grants anything but an int in `min..=max` ends the direction with
    `SpliceEnd.LIMITER_FAILED`; a `try_acquire` that raises grants nothing;
    a `refund` that raises changes nothing. An invalid positive grant is
    refunded at once."""

    @property
    def max_burst_bytes(self) -> int:
        """Maximum atomic grant, regardless of the current balance."""
        ...

    def acquire(self, minimum: int, maximum: int, /) -> int | Awaitable[int]:
        """Waits for and takes a grant between the minimum and maximum."""
        ...

    def try_acquire(self, minimum: int, maximum: int, /) -> int:
        """Takes a grant between the minimum and maximum. Returns zero when it would wait."""
        ...

    def refund(self, n: int, /) -> None:
        """Returns `n` unused bytes. This method must never raise."""
        ...


class SpliceEnd(_Enum):
    """How one direction of a splice ended."""

    FINISHED = "finished"
    RESET = "reset"
    STOPPED = "stopped"
    UPSTREAM_LOST = "upstream_lost"
    """The upstream session ended: the downstream part was reset with
    `SpliceDirection.code`, the session's nonzero application close code
    (`CONNECTION_CLOSE` 0x1d from either end), else `ZMUX_CARRIER_FAILED`."""
    DOWNSTREAM_LOST = "downstream_lost"
    """The downstream session ended: the upstream part was stopped with
    `SpliceDirection.code`, chosen as for `UPSTREAM_LOST`."""
    CANCELLED = "cancelled"
    """Aborted with `SpliceAbort`; `SpliceDirection.code` is its code."""
    LIMITER_FAILED = "limiter_failed"
    """The direction's limiter failed (see `Limiter`): the downstream part
    was reset and the upstream part stopped with `ZMUX_CANCELLED`."""
    HOOK_RESET = "hook_reset"
    """A hook reset the target and stopped the source with its chosen code."""
    HOOK_FAILED = "hook_failed"
    """A hook failed or exceeded its output budget."""
    WAIT_TIMEOUT = "wait_timeout"
    """A reliable input expired while waiting."""
    PACKET_ERROR = "packet_error"
    """A malformed capsule ended the direction with `ZMUX_PACKET_ERROR`."""


class SpliceDropReason(_Enum):
    """Why the relay discarded an input before publication."""

    HOOK = "dropped_hook"
    EXPIRED = "dropped_expired"
    QUEUE_FULL = "dropped_queue_full"
    LIMITER = "dropped_limiter"
    BLOCKED = "dropped_blocked"
    TOO_LARGE = "dropped_too_large"
    NO_PATH = "dropped_no_path"
    SEQUENCE_EXHAUSTED = "dropped_sequence_exhausted"
    FLOW_CLOSED = "dropped_flow_closed"
    CODEL = "dropped_codel"


@dataclass(frozen=True, slots=True, kw_only=True)
class SpliceDrops:
    """Counts of datagram groups discarded before target publication."""

    dropped_hook: int
    dropped_expired: int
    dropped_queue_full: int
    dropped_limiter: int
    dropped_blocked: int
    dropped_too_large: int
    dropped_no_path: int
    dropped_sequence_exhausted: int
    dropped_flow_closed: int
    dropped_codel: int

    @property
    def total(self) -> int:
        """Number of groups discarded for all reasons."""
        return sum(dataclasses.astuple(self))


class SpliceHandoffStats(NamedTuple):
    """One snapshot of target acceptance and local carrier settlement."""

    accepted_bytes: int
    """Logical bytes accepted by the target."""
    first_carrier_bytes: int
    """Logical bytes handed off completely to a local carrier for the first time."""
    unsent_bytes: int
    """Accepted bytes that lost their final local carrier opportunity."""
    pending_bytes: int
    """Accepted bytes still waiting for their first local carrier outcome."""
    unsent_refunded_bytes: int
    """Prepaid bytes the relay returned after their final carrier opportunity."""
    native_count: int
    """Datagrams first handed off in native form."""
    record_count: int
    """Datagrams first handed off in a record."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SpliceDirection:
    """Forwarding and accounting for a finished splice direction."""

    bytes: int
    datagram_bytes: int
    datagrams_as_capsules: int
    input_units: int
    input_bytes: int
    enqueued_items: int
    replacements: int
    drops: SpliceDrops
    mirror_misses: int
    wait_time: float
    """Time spent waiting on hook readiness in seconds."""
    capsule_count: int
    accepted_bytes: int
    """Logical bytes accepted by the target, including capsule headers."""
    handoffs: _zmux.SpliceHandoffs | None
    """Live settlement for controlled or limited directions."""
    payload_copy_bytes: int
    encode_bytes: int
    mirror_copy_bytes: int
    pre_admission_refunded_bytes: int
    """Bytes refunded by the relay before target acceptance at direction end."""
    end: SpliceEnd
    code: int | None
    """The application code of the end: set for `RESET`, `STOPPED`,
    `CANCELLED`, `HOOK_RESET`, and for `UPSTREAM_LOST` and `DOWNSTREAM_LOST`
    (the code the other side's stream ended with)."""
    cause: str | None
    """Local budget failure, when it caused the direction to end."""


class SpliceDisposition(NamedTuple):
    """Local target outcome of an admitted injection.

    A submitted injection may still be pending in the direction's handoffs.
    """

    status: Literal["submitted", "dropped", "direction_ended"]
    sequence: int
    generation: int
    accepted_bytes: int
    """Logical bytes accepted by the target, including a partial write."""
    enqueued_items: int
    """Complete items accepted by the target."""
    drop_reason: SpliceDropReason | None
    end: SpliceEnd | None
    code: int | None


class SpliceEvent(NamedTuple):
    """A committed event from the direction owner."""

    route: SpliceRoute
    kind: Literal["hooks_replaced", "pause_acknowledged", "direction_finished"]
    generation: int | None
    token: int | None
    end: SpliceEnd | None
    code: int | None


@dataclass(frozen=True, slots=True)
class SpliceProgress:
    """A cumulative completion snapshot of one splice direction, as
    `on_progress` receives it. A byte or datagram is complete once the
    target accepted it (a stream's send buffer, a datagram's send queue, the
    last byte of a capsule); remote delivery is not meant. Both totals use
    the units of the result's `bytes` and `datagram_bytes`."""

    direction: SpliceRoute
    bytes: int
    """Reliable payload completed so far."""
    datagram_bytes: int
    """Datagram payload completed so far."""
    final: bool
    """The direction's one last notification: its totals are the result's."""


@dataclass(frozen=True, slots=True)
class SpliceResult:
    """The two directions of a finished splice."""

    a_to_b: SpliceDirection
    b_to_a: SpliceDirection


class SendPolicy(_Enum):
    """How a packet stream sends a packet."""

    PREFER_DATAGRAM = "prefer_datagram"
    """As a datagram when the session's datagrams are in use and the packet
    fits the stream's largest datagram now, else as a capsule. A datagram a
    limiter refuses is dropped, never sent as a capsule instead."""
    STREAM_ONLY = "stream_only"
    """Always as a capsule: in order and reliably."""
    DATAGRAM_ONLY = "datagram_only"
    """Always as a datagram: a packet that does not fit fails."""


class Sent(_Enum):
    """How a packet left."""

    DATAGRAM = "datagram"
    CAPSULE = "capsule"
    CAPSULE_QUEUED = "capsule_queued"
    """Only `try_send`: queued behind earlier capsules. A later drop is
    counted in `PacketStats`, never reported."""


class Packet(NamedTuple):
    """A packet received: its Context ID and payload."""

    context: int
    payload: bytes


@dataclass(frozen=True, slots=True)
class PacketStats:
    """The counters of a packet stream or of one of its halves."""

    sent_datagrams: int
    sent_capsules: int
    dropped_too_large: int
    """Not sent: too large, under any policy: above the largest datagram
    for `SendPolicy.DATAGRAM_ONLY`, or above the carriers' record limit
    while within the peer's structural limit for `PREFER_DATAGRAM`."""
    dropped_limited: int
    """Not sent: a datagram limiter refused them."""
    received_datagrams: int
    received_capsules: int
    skipped_capsules: int
    """Capsules of unknown types skipped."""
    queued_capsules: int
    """Packets `try_send` queued as capsules."""
    dropped_overflow: int
    """Queued packets of either form evicted, oldest first, to fit
    `DatagramConfig.stream_receive_bytes`."""
    dropped_deadline: int
    """Queued capsules dropped at their deadline."""
    dropped_closed: int
    """Queued capsules dropped because the stream's sending ended."""
    pending_capsule_bytes: int
    """Gauge: payload bytes of queued capsules and of committed capsules not yet written."""


class DuplicateRule(_Enum):
    """The value that decided between duplicate sessions."""

    IDENTITY = "identity"
    SESSION_NONCE = "session_nonce"
    ROLE_NONCE = "role_nonce"


@dataclass(frozen=True, slots=True, kw_only=True)
class Resolved:
    """The outcome of `resolve_duplicate`: the session kept, the one being
    drained, the rule that decided, and whether a rejoin was started."""

    survivor: _zmux.Session
    loser: _zmux.Session
    rule: DuplicateRule | str
    rejoin_started: bool

    def __post_init__(self) -> None:
        object.__setattr__(self, "rule", _enum_of(DuplicateRule, str(self.rule)))


class Scheduler(_Enum):
    """A built-in scheduling policy (`Config.scheduling.scheduler`; its value, a
    string, is accepted too). The binding takes no policy written in
    Python: one would run on the driver's decision path under the
    interpreter lock."""

    AFFINITY = "affinity"
    SESSION_AFFINITY = "session-affinity"
    SPREAD_ETA = "spread-eta"
    SPREAD_ROUND_ROBIN = "spread-round-robin"
    SPREAD_RATE_WEIGHTED = "spread-rate-weighted"


class Redundancy(_Enum):
    """`Config.scheduling.redundancy` (its value, a string, is accepted too): `URGENT`
    sends the stream directions of urgency 0 to 2 and the first chunk after
    an idle period redundantly on a second pipe; `OFF` sends nothing
    redundantly."""

    URGENT = "urgent"
    OFF = "off"


class KeyAlg(enum.IntEnum):
    """A key algorithm of the secure carrier: what a KeyId and a signing key
    are of."""

    X25519 = _zmux._KEYALG_X25519
    MLDSA44 = _zmux._KEYALG_MLDSA44


class Tracer:
    """`Config(tracer=...)`: observes a session's events without taking them
    from `Session.events()`. Subclass it and override what you need; each
    method runs on the `Config`'s event loop, in order
    (every session of the `Config` tells the one tracer, each session's
    calls in its own order), and an exception is reported as unraisable.
    Each session has a backlog of 256 events for the loop, fixed: an event
    that finds it full is dropped and counted in a `dropped` of that
    session, which is told before the next event delivered or before
    `closed`; `established`, `dropped` and `closed` take no room from the
    backlog and are never dropped, and `closed` is the last call. The one
    exception is a closed loop: nothing is delivered then, `established`
    and `closed` included, and nothing is reported afterwards."""

    def established(self, session: SessionId) -> None:
        """The session `session` (its `Session.id`) was established."""

    def event(self, session: SessionId, event: Event) -> None:
        """A session event."""

    def dropped(self, session: SessionId, count: int) -> None:
        """`count` events of the session `session` were dropped here, before
        the next event delivered or before `closed`: its backlog of 256
        events for the event loop was full."""

    def closed(self, session: SessionId, reason: BaseException) -> None:
        """The session ended, with the reason (the error `Session` calls
        raise from then on); nothing of it follows."""


_DEFAULT_SCHEDULER = _enum_of(Scheduler, _DEFAULTS["scheduler"])
_DEFAULT_REDUNDANCY = _enum_of(Redundancy, _DEFAULTS["redundancy"])


@dataclass(frozen=True, kw_only=True, slots=True)
class Timeouts:
    """Session timeouts settings. Durations are seconds."""

    handshake_timeout: float | None = _DEFAULTS["handshake_timeout"]
    join_timeout: float = _DEFAULTS["join_timeout"]
    max_idle_timeout: float | None = _DEFAULTS["max_idle_timeout"]


@dataclass(frozen=True, kw_only=True, slots=True)
class Windows:
    """Session windows settings. Durations are seconds."""

    initial_connection_receive_window: int = _DEFAULTS[
        "initial_connection_receive_window"
    ]
    initial_stream_receive_window: int = _DEFAULTS["initial_stream_receive_window"]
    latency_budget: float = _DEFAULTS["latency_budget"]
    max_connection_receive_window: int | Auto = _DEFAULTS[
        "max_connection_receive_window"
    ]
    max_send_record: int = _DEFAULTS["max_send_record"]
    max_stream_receive_window: int | Auto = _DEFAULTS["max_stream_receive_window"]
    send_buffer: int = _DEFAULTS["send_buffer"]


@dataclass(frozen=True, kw_only=True, slots=True)
class MultipathConfig:
    """Initial attachment limits and Join authorization.
    Set steady_attachments to the number of concurrent paths. Leave
    local_carriers unset to follow the initial protocol envelope. Inspect
    membership.capacity().local_carrier_limit for the effective count.
    Install a newer membership.session_policy to change limits or revoke
    previously granted authorization. Durations are seconds."""

    join_early_hello: int | None = _DEFAULTS["join_early_hello"]
    max_lanes: int = _DEFAULTS["max_lanes"]
    resume_timeout: float | None = _DEFAULTS["resume_timeout"]
    pipe_auth: PipeAuth | None = field(default=None, repr=False)
    steady_attachments: int = _DEFAULTS["steady_attachments"]
    join_headroom: int = _DEFAULTS["join_headroom"]
    local_carriers: int | None = _DEFAULTS["local_carriers"]
    pending_peer_joins: int = _DEFAULTS["pending_peer_joins"]
    recovery_burst: int = _DEFAULTS["recovery_burst"]
    revision: int = _DEFAULTS["revision"]
    authorize_join: Callable[[JoinAuthorization], bool | Awaitable[bool]] | None = (
        field(default=None, compare=False, repr=False)
    )
    join_source_routes: tuple[str, ...] | None = None
    candidate_exclusions: tuple[tuple[str, Directions], ...] = ()
    stability_hold: float = _DEFAULTS["stability_hold"]


@dataclass(frozen=True, kw_only=True, slots=True)
class EarlyData:
    """Session early data settings. Durations are seconds."""

    carrier_early_data: bool = _DEFAULTS["carrier_early_data"]
    hold_first_flight: bool = _DEFAULTS["hold_first_flight"]


@dataclass(frozen=True, kw_only=True, slots=True)
class SecurityConfig:
    """Session security settings. Durations are seconds."""

    allow_record_mode: (
        Callable[[RecordPolicyInput, RecordMode, Any], bool | Awaitable[bool]] | None
    ) = field(default=None, compare=False)
    epoch_policy: EpochPolicy = EpochPolicy()
    record_policy: RecordPolicy | None = None
    session_crypto: SessionCrypto = SessionCrypto.LOCAL
    early_data: EarlyData = EarlyData()

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "record_policy", _freeze_config_value(self.record_policy)
        )


@dataclass(frozen=True, kw_only=True, slots=True)
class Scheduling:
    """Session scheduling settings. Durations are seconds."""

    liveness: Liveness = Liveness()
    min_rtt_evidence_validity: float | None = None
    overflow_delay: float = _DEFAULTS["overflow_delay"]
    peer_quality_max_age: float | None = None
    peer_quality: bool = _DEFAULTS["peer_quality"]
    probation: float | Auto | None = _DEFAULTS["probation"]
    queue_delay_window: float = _DEFAULTS["queue_delay_window"]
    redundancy: Redundancy | str = _DEFAULT_REDUNDANCY
    rtt_evidence_validity: float | None = None
    scheduler: Scheduler | str = _DEFAULT_SCHEDULER
    spread_chunk: int = _DEFAULTS["spread_chunk"]


@dataclass(frozen=True, kw_only=True, slots=True)
class Hooks:
    """Callbacks run on the asyncio loop bound to this configuration.
    Create the configuration on that loop or let its first use bind it.
    A before_active hook can reject activation by raising. Its timeout
    is in seconds. Keep synchronous callbacks short so they do not delay IO."""

    allow_connection_window_increase: Callable[[int], bool | Awaitable[bool]] | None = (
        field(default=None, compare=False)
    )
    before_active_timeout: float | None = _DEFAULTS["before_active_timeout"]
    before_active: Callable[[ActivePoint], Awaitable[None] | None] | None = field(
        default=None, compare=False
    )
    inbound_join: Callable[[InboundJoin], None] | None = field(
        default=None, compare=False
    )
    logger: logging.Logger | None = field(default=None, repr=False, compare=False)
    tracer: Tracer | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True, kw_only=True, slots=True)
class ShapingConfig:
    """Session shaping settings. Durations are seconds."""

    budget: ShapingBudget | None = None
    bundle: ShapingBundle | None = field(default=None, repr=False, compare=False)
    by_carrier: Mapping[CarrierKind | str | None, str] | None = field(
        default=None, compare=False
    )
    by_variant: Mapping[str, str] | None = field(default=None, compare=False)
    handshake_shaper: ShapingBundle | None = field(
        default=None, repr=False, compare=False
    )
    limits: ShapingLimits | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "limits", _freeze_config_value(self.limits))
        object.__setattr__(self, "by_carrier", _freeze_config_value(self.by_carrier))
        object.__setattr__(self, "by_variant", _freeze_config_value(self.by_variant))


@dataclass(frozen=True, kw_only=True, slots=True)
class RuntimeConfig:
    """Session runtime settings. Durations are seconds."""

    accounting_tickets: _zmux.AccountingTickets | None = field(
        default=None, repr=False, compare=False
    )
    accounting: AccountingPolicy = AccountingPolicy()
    clock_domain: _zmux.ClockDomain | None = None
    protocols: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        if self.protocols is not None:
            object.__setattr__(self, "protocols", tuple(self.protocols))


class _ConfigChanges(TypedDict, total=False):
    enable_datagrams: bool
    max_incoming_streams: int
    max_incoming_uni_streams: int | Staged
    memory_budget: _zmux.MemoryBudget | None
    timeouts: Timeouts
    windows: Windows
    datagram: DatagramConfig
    multipath: MultipathConfig
    security: SecurityConfig
    scheduling: Scheduling
    hooks: Hooks
    shaping: ShapingConfig
    runtime: RuntimeConfig


@dataclass(frozen=True, kw_only=True)
class Config:
    """Immutable session settings. Omission keeps the Rust defaults. Durations are seconds.
    Listener sessions draw from the listener budget. Standalone sessions can share a MemoryBudget.
    Datagram queue settings do not enable the service. Set enable_datagrams explicitly.
    """

    enable_datagrams: bool = _DEFAULTS["enable_datagrams"]
    max_incoming_streams: int = _DEFAULTS["max_incoming_streams"]
    """Concurrent peer bidirectional streams. When credit runs out, the peer's
    open_bi waits and try_open_bi raises a retryable StreamError. Use
    session.tuning.raise_incoming_streams(bidi=...) to raise the limit.
    """
    max_incoming_uni_streams: int | Staged = _DEFAULTS["max_incoming_uni_streams"]
    memory_budget: _zmux.MemoryBudget | None = _DEFAULTS["memory_budget"]
    timeouts: Timeouts = Timeouts()
    windows: Windows = Windows()
    datagram: DatagramConfig = DatagramConfig()
    multipath: MultipathConfig = MultipathConfig()
    security: SecurityConfig = SecurityConfig()
    scheduling: Scheduling = Scheduling()
    hooks: Hooks = Hooks()
    shaping: ShapingConfig = ShapingConfig()
    runtime: RuntimeConfig = RuntimeConfig()
    _native: Any = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        # Check the Python containers before accessing their fields. Rust owns
        # the settings themselves, including cross-field and range validation.
        for name, group in _CONFIG_GROUPS:
            if not isinstance(getattr(self, name), group):
                raise _group_error(name, group)
        if not isinstance(self.security.early_data, EarlyData):
            raise _group_error("security.early_data", EarlyData)
        paths = {
            "datagram": self.datagram,
            "datagram.queue_delay": self.datagram.queue_delay,
            "datagram.receive_bytes": self.datagram.receive_bytes,
            "datagram.receive_queue": self.datagram.receive_queue,
            "datagram.send_bytes": self.datagram.send_bytes,
            "datagram.send_queue": self.datagram.send_queue,
            "datagram.stream_queue": self.datagram.stream_queue,
            "enable_datagrams": self.enable_datagrams,
            "hooks.allow_connection_window_increase": self.hooks.allow_connection_window_increase,
            "hooks.before_active_timeout": self.hooks.before_active_timeout,
            "hooks.before_active": self.hooks.before_active,
            "hooks.inbound_join": self.hooks.inbound_join,
            "hooks.logger": self.hooks.logger,
            "hooks.tracer": self.hooks.tracer,
            "max_incoming_streams": self.max_incoming_streams,
            "max_incoming_uni_streams": self.max_incoming_uni_streams,
            "memory_budget": self.memory_budget,
            "multipath.join_early_hello": self.multipath.join_early_hello,
            "multipath.max_lanes": self.multipath.max_lanes,
            "multipath.resume_timeout": self.multipath.resume_timeout,
            "runtime.accounting_tickets": self.runtime.accounting_tickets,
            "runtime.accounting": self.runtime.accounting,
            "runtime.clock_domain": self.runtime.clock_domain,
            "runtime.protocols": self.runtime.protocols,
            "scheduling.liveness": self.scheduling.liveness,
            "scheduling.min_rtt_evidence_validity": self.scheduling.min_rtt_evidence_validity,
            "scheduling.overflow_delay": self.scheduling.overflow_delay,
            "scheduling.peer_quality_max_age": self.scheduling.peer_quality_max_age,
            "scheduling.peer_quality": self.scheduling.peer_quality,
            "scheduling.probation": self.scheduling.probation,
            "scheduling.queue_delay_window": self.scheduling.queue_delay_window,
            "scheduling.redundancy": self.scheduling.redundancy,
            "scheduling.rtt_evidence_validity": self.scheduling.rtt_evidence_validity,
            "scheduling.scheduler": self.scheduling.scheduler,
            "scheduling.spread_chunk": self.scheduling.spread_chunk,
            "security.allow_record_mode": self.security.allow_record_mode,
            "security.early_data.carrier_early_data": self.security.early_data.carrier_early_data,
            "security.early_data.hold_first_flight": self.security.early_data.hold_first_flight,
            "security.epoch_policy": self.security.epoch_policy,
            "multipath.pipe_auth": self.multipath.pipe_auth,
            "security.record_policy": self.security.record_policy,
            "security.session_crypto": self.security.session_crypto,
            "shaping.budget": self.shaping.budget,
            "shaping.bundle": self.shaping.bundle,
            "shaping.by_carrier": self.shaping.by_carrier,
            "shaping.by_variant": self.shaping.by_variant,
            "shaping.handshake_shaper": self.shaping.handshake_shaper,
            "shaping.limits": self.shaping.limits,
            "timeouts.handshake_timeout": self.timeouts.handshake_timeout,
            "timeouts.join_timeout": self.timeouts.join_timeout,
            "timeouts.max_idle_timeout": self.timeouts.max_idle_timeout,
            "windows.initial_connection_receive_window": self.windows.initial_connection_receive_window,
            "windows.initial_stream_receive_window": self.windows.initial_stream_receive_window,
            "windows.latency_budget": self.windows.latency_budget,
            "windows.max_connection_receive_window": self.windows.max_connection_receive_window,
            "windows.max_send_record": self.windows.max_send_record,
            "windows.max_stream_receive_window": self.windows.max_stream_receive_window,
            "windows.send_buffer": self.windows.send_buffer,
            "multipath": self.multipath,
        }
        object.__setattr__(self, "_native", _zmux.Config(**paths))

    def replace(self, **changes: Unpack[_ConfigChanges]) -> Config:
        """A copy with `changes` applied."""
        return dataclasses.replace(self, **changes)


_CONFIG_GROUPS = tuple(
    (item.name, type(item.default))
    for item in dataclasses.fields(Config)
    if dataclasses.is_dataclass(item.default)
)


def _group_error(name: str, group: type) -> InvalidArgumentError:
    error = InvalidArgumentError(
        f"invalid {name}: pass {group.__name__} or omit the group"
    )
    error.kind = ErrorKind.INVALID_CONFIG
    return error


def _offered_copy(config: Config) -> Config:
    """Copy the already snapshotted configuration without rebuilding it."""
    return copy.copy(config)


_LISTENER: Final[dict[str, Any]] = _zmux._listener_defaults()


@dataclass(frozen=True, kw_only=True, slots=True)
class ListenerLimits:
    """The bounds of a `Listener` that `Listener.limits` changes while it
    runs; `ListenerConfig.limits` gives the initial values, and the listener
    holds the live ones. `max_pending` (1024; `None`: unlimited) bounds every
    carrier before it enters a session, from its source slot through the
    outer handshake, the admission, the transform, classification and join
    verification; when it is full the oldest stalled carrier makes room,
    else the new one is closed. `max_pending_per_source` (8, at least 2)
    bounds those of one source (counted as `source_prefix_v4` and
    `source_prefix_v6` say). `max_pending_per_session` (4) bounds the
    pending joins of one session. `max_suspended` (1024) bounds the
    suspended sessions. `handshake_timeout` (10 s; `None`: no bound) bounds
    each handshake of a carrier: its outer handshake, its admission response
    and a handshake an inbound transform runs, from its arrival, a split
    half's wait for its partner, and the new session's exchange of
    transport parameters; an incoming session takes it from here, so the
    `Config.timeouts.handshake_timeout` of the listener and of every configuration
    its hooks select must stay at its default. `first_record_timeout`
    (2 s; no off setting) bounds a carrier's first record.
    `pending_join_timeout` (`DEFAULT_JOIN_TIMEOUT`; positive, at most
    `MAX_JOIN_TIMEOUT`) bounds a join that names a session whose parameters
    went out before it was published, from the lookup of its locator to its
    end; a join to a published session has that session's
    `Config.timeouts.join_timeout`. A carrier takes its timeouts once, when it
    arrives; a change applies to the carriers after it. Change these limits with
    `listener.limits = dataclasses.replace(listener.limits, ...)`.
    The listener's shared budget has its own `MemoryBudget.set_limit` method.

    A source is counted by its first `source_prefix_v4` bits (0 to 32;
    `None`: 32, the address on its own) when IPv4 and its first
    `source_prefix_v6` bits (0 to 128; `None`: 64) when IPv6, ports ignored
    and an IPv4-mapped IPv6 address counted as IPv4; 0 counts a whole
    family as one source. The same aggregation serves the per-source bound,
    the source's stalled carriers, the stall duration and the limit on
    failed join verifications. A change applies to carriers that arrive
    after it; a held carrier keeps the source it was counted under on
    arrival. `Listener.limits()` reports an unset prefix as its default.
    A value outside its range raises `ValueError` and changes nothing."""

    max_pending: int | None = _LISTENER["max_pending"]
    max_pending_per_source: int = _LISTENER["max_pending_per_source"]
    max_suspended: int = _LISTENER["max_suspended"]
    handshake_timeout: float | None = _LISTENER["handshake_timeout"]
    first_record_timeout: float = _LISTENER["first_record_timeout"]
    pending_join_timeout: float = _LISTENER["pending_join_timeout"]
    session_receive_growth_limit: int = _LISTENER["session_receive_growth_limit"]
    """Additional physical receive bytes per session above its bootstrap grant.
    Zero uses a quarter of the listener budget, or unlimited with no budget.
    A negative value removes the per-session cap. Updates affect new grants."""
    source_prefix_v4: int | None = _LISTENER["source_prefix_v4"]
    source_prefix_v6: int | None = _LISTENER["source_prefix_v6"]


@dataclass(frozen=True, kw_only=True)
class ListenerConfig:
    """The configuration of a `Listener` besides its sessions' `Config`:
    what it takes in, and how it judges carriers. A keyword left out keeps
    the library's default; durations are seconds.

    Bounds: `limits` (a `ListenerLimits`) holds the initial values of the
    bounds `Listener.limits` changes while it runs: the source prefixes,
    the handshake, first-record and pending-join timeouts among them.
    `max_record_size` (65535),
    `accept_sessions` (`True`). `max_unaccepted` (1024; `None`: unlimited;
    0 refuses every session) bounds the sessions that completed
    establishment and wait for `Listener.accept`: sessions still
    establishing and carriers not yet classified do not count. A session
    that completes while the queue is full is refused with
    `CONNECTION_REFUSED` after its transport parameters, and one that
    `accept` took frees its place at once, so a lane or Join of the
    accepted session is admitted right after.
    `instance_id` (at most 8 bytes) starts every session locator, for
    load-balancer stickiness. `on_pipe_attached(session, pipe)` is called
    once for every bootstrap and every Join the listener
    admitted through `handle_pipe` or a `serve_*` entry (the QUIC and
    WebTransport adapters included), as soon as its `Pipe` is installed and
    outside the session's own locking: it may start `await pipe.wait_first_rtt()`
    in a task without delaying admission. A lane belongs to the existing pipe,
    and a refused or fallen-back carrier produces no call. It is a plain
    callable (an `async def` raises `TypeError`) that runs on the event loop,
    in the listener's context; `session` is a handle of the session that
    `accept` returns, and an exception is reported as unraisable.

    Behind reverse proxies, load balancers or CDNs, `trusted_proxies` lists
    their networks (`"10.0.0.0/8"`, a bare address): a carrier from one of
    them has as its source, for the per-source limits and the admission, the
    client the intermediary reports, in a PROXY protocol header with
    `proxy_protocol`, or in the HTTP header field `forwarded_header`
    (`Forwarded`, or a list such as `X-Forwarded-For`). Reports from other
    peers are ignored.

    Judgement: `admission` applies at every entry (every `serve_*` and
    `handle_pipe`), in one order: the carrier takes a slot of its source's
    `limits.max_pending_per_source` (refused at once beyond it), then its outer
    handshake (TLS, HTTP upgrade, QUIC), then the admission, then its first
    record. `inbound_transform(pipe, hint)` runs once for every carrier
    after its admission and before its first record, each half of a split
    bootstrap included, and returns the carrier the listener goes on with
    (typically `await pipe.wrap(layer, server_side=True)`, or `pipe`
    itself); `async`, it runs on the listener's event loop. It holds the
    carrier's source slot and `handshake_timeout` bounds it (then it is
    cancelled); the first-record timeout runs from its return. A carrier of
    another kind (other halves or framing), an exception or the bound closes
    the carrier as a setup failure; an exception other than a cancellation
    is reported as unraisable. `on_reject(info)` decides what happens to an
    unauthenticated carrier: an unknown Locator, a failed Hello, a refused
    Establish (it may be `async`; past the handshake timeout the carrier is
    closed). Nothing is sent either way. `fallback(takeover)` (it may be
    `async`) receives the carrier itself on an explicit
    `AdmissionVerdict.takeover(value=...)`. HTTP writes the accepted
    response head first and hands over the request and response bodies.
    Without a byte-stream target the carrier stalls. A
    `AdmissionVerdict.fallback(value=...)` or a prefix timeout configured
    for fallback uses the normal handler for that carrier: the HTTP
    adapter's fallback for requests, the byte-stream target for streams.
    The call runs to its end whatever the
    listener does (its close included); once it returned, what it neither
    took (`into_pipe`, `into_messages`) nor detached is closed, and so is
    what the adapter holds of the carrier (the QUIC connection, the
    WebTransport session, the HTTP response) unless it called
    `Takeover.detach()`. An exception is reported as unraisable and closes
    the carrier. Every Python hook of the
    listener runs on its event loop: the one running when the `Listener` is
    made, else the one running at its first use (`async with`, a `serve_*`,
    `handle_pipe`, `accept`); an admission decider runs on the loop running
    when the `Admission` is made, else on the listener's. Once that loop
    closes, hooks are answered without it as for a `Config` (a decider
    refuses at once), until a use from a running loop binds the listener
    to that loop. `secure_server` runs Establish on
    every new carrier; it is a transform, so not together with
    `inbound_transform`; its handshakes pay under the budget of
    `SecureServer(shaping_budget=...)`, the built-in lightweight one when
    that is unset, apart from every session's.

    Setup: three hooks see a carrier through its `CarrierIdentity`.
    `offer_config(request)` is a plain callable that answers at once, on a
    thread of the library and not on the event loop, so it must be quick,
    must not block, and has no effect to undo: most carriers it is asked
    for become no session. It returns the `Config` whose transport
    parameters the carrier is sent before the listener knows what it
    becomes, or `None` for the listener's. It is asked once whenever a shared
    carrier or a secure handshake offers early parameters, including while
    draining. The peer may act on the parameters it was sent: the session's
    final configuration can only raise the stream limits and the connection
    window. `session_config(request)` runs once for every carrier that
    the listener decides to take as a new session (after it receives the
    peer's parameters or the secure handshake commits). Drain refusals, joins
    and lanes skip it. It returns its `Config`, or `None` for the offered one,
    else the listener's (or is `async` and resolves to one within the
    handshake timeout); joins verify with the session's own. The listener's
    memory budget, its clock and the bounds of the setup stay its own.
    `on_abandon(carrier, reason)` is a plain callable run on the event loop
    exactly once for each carrier identified as a new session by the peer's
    parameters or a successful secure handshake commit that never reaches
    `accept`. This includes drain refusals and sessions still queued when
    the listener closes. The host can release its state using the carrier
    identity and `AbandonReason`.

    `session_config` refuses a session by raising, as a gate's `commit`
    does: `RefusalError(code, reason=...)` closes it with that application
    close, `VerifyRejectedError` and `VerifyUnavailableError` with
    `CONNECTION_REFUSED`. Any other exception, or a result that is neither a
    `Config` nor `None`, is a failure of the host: reported as unraisable,
    and the close is `INTERNAL_ERROR`. An invalid configuration, or one that
    changes parameters the peer was sent, refuses with `CONNECTION_REFUSED`.
    A peer that was not sent parameters is still told of a `RefusalError`;
    for the rest its carrier closes without a byte, as for every exception
    of `offer_config`. All count as `rejected`. The hooks may call the
    listener, `close` included.
    `logger` receives the failures of the listener's own callbacks that it
    contains; its sessions log through their `Config.hooks.logger`. The
    listener's logger runs on its event loop. A warning reports lines
    dropped when the log queue fills."""

    limits: ListenerLimits = ListenerLimits()
    memory_budget: _zmux.MemoryBudget | None = _LISTENER["memory_budget"]
    """Budget shared by all sessions of this listener. `None` gives each
    listener its own 1 GiB. Pass `MemoryBudget(None)` for unlimited memory.
    Change a shared limit with `MemoryBudget.set_limit`."""
    max_record_size: int = _LISTENER["max_record_size"]
    accept_sessions: bool = _LISTENER["accept_sessions"]
    max_unaccepted: int | None = _LISTENER["max_unaccepted"]
    instance_id: bytes = b""
    on_pipe_attached: Callable[[_zmux.Session, _zmux.Pipe], object] | None = field(
        default=None, compare=False
    )
    trusted_proxies: Sequence[str] | None = None
    forwarded_header: str | None = None
    proxy_protocol: bool = False
    admission: Admission | None = field(default=None, compare=False)
    inbound_transform: (
        Callable[[PipeIo, PipeHint], Awaitable[PipeIo] | PipeIo] | None
    ) = field(default=None, compare=False)
    on_reject: (
        Callable[[RejectInfo], RejectAction | str | Awaitable[RejectAction | str]]
        | None
    ) = field(default=None, compare=False)
    secure_server: SecureServer | None = field(default=None, compare=False)
    fallback: Callable[[Takeover], Awaitable[None] | None] | None = field(
        default=None, compare=False
    )
    offer_config: Callable[[OfferRequest], Config | None] | None = field(
        default=None, compare=False
    )
    session_config: (
        Callable[[SessionRequest], Config | Awaitable[Config | None] | None] | None
    ) = field(default=None, compare=False)
    on_abandon: Callable[[CarrierIdentity, AbandonReason], object] | None = field(
        default=None, compare=False
    )
    logger: logging.Logger | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True, kw_only=True)
class Shaper:
    """What `Session.shaping.shaper` is assigned to shape every outbound pipe: either
    the JSON `definition`, or `by_kind` (definitions by carrier kind, the
    `None` key the default, for a pipe of no kind or of a kind not listed)
    and `by_variant` (by carrier variant, which come first; a pipe without a
    definition is not shaped); not both, and one of them (assign `None` to
    `Session.shaping.shaper` to disable shaping). `limits` bounds the definitions,
    `seed` (for tests) makes every pipe draw the same deterministic sequence
    instead of the operating system's generator (never use it for real
    traffic), and `budget` is the spending budget (`None`: the built-in
    one). An invalid definition raises `ValueError` at assignment."""

    definition: str | None = None
    by_kind: Mapping[CarrierKind | str | None, str] | None = None
    by_variant: Mapping[str, str] | None = None
    limits: ShapingSizeLimits | None = None
    seed: bytes | None = None
    budget: ShapingBudget | None = None

    def __post_init__(self) -> None:
        _zmux._check_shaper_sources(self)


@runtime_checkable
class CarrierCredential(Protocol):
    """What a client presents to a server's admission on a new carrier, as
    `carrier_credential=` of the `dial_*` functions (`PrefixAuth` is one). Called
    once per carrier, after its handshake, on the library's thread that
    dials (the one hook that runs there: it must be quick and not block):
    `info.export()` gives the exporter of that handshake for a bound
    credential. An exception fails the dial."""

    def prefix(self, info: CarrierInfo) -> bytes:
        """The bytes a stream, HTTP request body or QUIC carrier starts with."""
        ...

    def header(self, info: CarrierInfo) -> tuple[str, str]:
        """The request header field `(name, value)` of a carrier decided on
        its HTTP request head (WebSocket, WebTransport)."""
        ...
