# zmuxio

[![CI](https://github.com/zmuxio/zmux-python/actions/workflows/ci.yml/badge.svg)](https://github.com/zmuxio/zmux-python/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/zmuxio.svg)](https://pypi.org/project/zmuxio/)
[![Python versions](https://img.shields.io/pypi/pyversions/zmuxio.svg)](https://pypi.org/project/zmuxio/)
[![License](https://img.shields.io/pypi/l/zmuxio.svg)](LICENSE)

Python bindings for zmux: multiplexed streams and datagrams over one or many
reliable byte pipes, wire-compatible with QMux (draft-ietf-quic-qmux). With a
plain QMux peer a session is a single-pipe QMux session; between two zmux
endpoints it adds multipath, resumption, stream preambles, priorities and
datagram flows.

The protocol and all I/O run in the Rust implementation on a runtime managed
by the extension; Python awaits the results on its asyncio loop.

```
pip install zmuxio      # import zmux; Python 3.12+, also free-threaded 3.14t
```

Prebuilt wheels: Linux (manylinux) x86_64, aarch64, armv7, ppc64le,
s390x and riscv64; Linux (musllinux) x86_64, aarch64, armv7 and i686; macOS
x86_64 and arm64; Windows x86_64 and x86. Other platforms (Windows on arm64,
for example) install from the sdist, which needs a Rust toolchain.

## A first session

This program runs as it is: an echo server and a client in one process.

```python
import asyncio

import zmux


async def main() -> None:
    async with zmux.Listener() as listener:
        host, port = await listener.serve_tcp("127.0.0.1", 0)

        async def serve() -> None:
            async for session in listener:
                async with session:
                    async for send, recv in session:
                        await send.write(await recv.read_to_end())
                        await send.finish()

        server = asyncio.create_task(serve())
        async with await zmux.connect_tcp(host, port) as session:
            send, recv = await session.open_bi(info=b"echo")
            await send.write(b"hello")
            await send.finish()
            print(await recv.read_to_end())
        server.cancel()


asyncio.run(main())
```

The other examples below are fragments: they assume a running event loop and
the names they use.

The root namespace holds what an application uses: sessions, listeners, pipes
and streams, their configuration, options, events, statistics and errors, and
the dial and serve entries. The rest has a namespace of its own: `zmux.adapter`
(what only the author of a carrier adapter or of an accept loop needs),
`zmux.sched` (the scheduler and redundancy settings) and
`zmux.helpers` (pipe pools, `splice`, limiters, duplicate sessions, packet streams).

## Terms

A **carrier** is one underlying connection that moves bytes or messages: a
TCP or TLS connection, a QUIC connection, an HTTP request, a WebSocket, a
stream of another session. A **pipe input** (`PipeIo`) is a carrier, or the
pair of carriers of a split, not yet given to a session. A **pipe** is one
path of a session between the two endpoints, carried by a carrier and named
by a `PipeId`. A **stream** belongs to the session, not to a pipe.

## Carriers

`dial_x(host, port, *, ...)` (a URL for the WebSocket, HTTP/3 and WebTransport
carriers) opens a carrier and returns a `PipeIo`; `connect_x` takes the same
arguments and a `config=`, dials, and returns a `Session`;
`Listener.serve_x(host, port, *, ...)` accepts and returns the bound
`(host, port)`. A host you pass, alone or in a `(host, port)` address, is a
`str` (a name or an IP literal) or an `ipaddress.IPv4Address` /
`IPv6Address`. An address reported to you (a peer, a source) is a `(host,
port)` tuple of `str` and `int`. `Session.connect(pipe, config=...)`,
`Session.accept(pipe, config=...)` and `Session.symmetric(pipe, config=...)`
(roles negotiated) start a session on a pipe input of your own.

| Carrier kind (`CarrierKind`) | Dial | Connect | Serve | `Candidate` |
|---|---|---|---|---|
| (none) | `dial_tcp` | `connect_tcp` | `serve_tcp` | |
| (none) | `dial_tls` | `connect_tls` | `serve_tls` | |
| `QUIC` | `dial_quic`, `QuicClient.dial` | `connect_quic`, `QuicClient.connect` | `serve_quic` | `Candidate.quic` |
| `WEBSOCKET` | `dial_websocket` | `connect_websocket` | `serve_websocket`, `serve_http(websocket=True)` | `Candidate.websocket` |
| `STREAMING` | `dial_streaming`, `dial_http2`, `Http2Connection.dial` then `open_pipe()` | `connect_streaming`, `connect_http2` | `serve_http` | `Candidate.streaming` |
| `SPLIT` | `dial_split`, `Http2Connection.open_split()` | `connect_split` | `serve_http` | `Candidate.split` |
| `EXCHANGE` | `dial_exchange` | `connect_exchange` | `serve_http(exchange=...)` | `Candidate.exchange` |
| `HTTP3` | `dial_http3` | `connect_http3` | `serve_http3` | `Candidate.http3` |
| `WEBTRANSPORT` | `dial_webtransport` | `connect_webtransport` | `serve_webtransport` | `Candidate.webtransport` |

For raw QUIC, the default TLS ALPN is `qmux-02` and its draft-01 alias
`qmux-01` is accepted. Use `zmux.next_protos()` to obtain that list, or
pass a custom identifier and use the result as `TlsConfig(alpn=...)`.
Use `h3` for zmux over HTTP/3 or WebTransport.

TLS settings come from `TlsConfig` (PEM paths or bytes; clients default to
the bundled web roots). `pipe_from_streams(reader, writer)` runs a session
over any asyncio stream pair (slower: bytes pass through Python), and
`zmux.adapter.pipe_pair()` gives an in-memory pipe whose other end you drive.

A `PipeIo`'s settings are properties, changed in place until the input is
given to a session: `carrier_kind`, `variant` (the host's name of the
transform a carrier runs, reported in `PipeStats.variant`), `write_overhead`
and `terminated_tls`; `declare_carrier_secure()` declares the carrier secure for the
Bound record mode, and `set_max_record(n)` limits the largest record
plaintext the carrier takes (at least 8192, the carrier record floor; no upper
bound; the smaller limit holds; a pipe whose limit falls below 8192 after a
Sealed transform's overhead is refused). What a carrier's author sets once is a parameter of the
function that builds the input (`pipe_from_streams`, `zmux.adapter.pipe_pair`):
`max_record` (as `set_max_record`), `exporter`, the exporter of an
end-to-end handshake, and `unsent` (a `zmux.adapter.UnsentCount` the
application keeps up to date, read by the session without the interpreter
lock).

Fragment, a QUIC session with a priority:

```python
session = await zmux.connect_quic(
    "example.net", 443, config=zmux.Config(max_idle_timeout=30.0)
)
async with session:
    send, recv = await session.open_bi(info=b"route", priority=zmux.Priority(1))
    async with send:  # finish on exit, reset on error
        await send.write(b"request")
    async for chunk in recv:  # until the end of the stream
        ...
```

Use `await QuicServer.bind(host, port=port, tls=tls)` when the application
needs to manage each incoming QUIC connection separately. Each
`await server.accept(listener)` starts a `QuicService` and hands accepted
sessions to the listener. Call `service.stop_admission()` to withdraw
pending setups while established sessions continue using their pipes and
lanes. Await `service.wait()` for teardown. Call `server.close()` to close
the endpoint and its connections.

HTTP: one endpoint serves every HTTP carrier on one path, each request told
apart by its head. `serve_http(host, port, exchange=..., websocket=True)`
takes bidirectional POSTs (`dial_streaming`), uplink POSTs and downlink GETs
(`dial_streaming(..., direction=zmux.Direction.OUT)` or `Direction.IN`), split
bootstraps (`dial_split`: a POST and a GET paired by a token, for paths that
stream each body but not both on one request; run them over TLS), exchange requests
and WebSocket upgrades. The exchange carrier is for paths that pass only
plain request and response HTTP; both ends share `psk` and `encoding`.
Fragment:

```python
opts = zmux.ExchangeOptions(psk=b"shared secret", encoding="base64")
await listener.serve_http("0.0.0.0", 8080, exchange=opts)  # server
session = await zmux.connect_exchange("example.net", 8080, options=opts)  # client
```

`Config(peer_quality=True)` (off by default) has both endpoints report their
outbound deliveries and measure the ACK-timing queue delay of what they receive.
`pipe.stats().receive_quality` then projects the receive direction as a
`ReceiveQuality`: `rtt` and `queue_delay` (per inbound lane, over a sliding
`Config(queue_delay_window=...)`, 30 s when 0) are measured here
(`QualitySource.LOCAL`), `delivery`, `load` and `physical_loss` are the peer's
report (`QualitySource.PEER`, aged out after `Config(peer_quality_max_age=...)`,
60 s by default). Each is a `QualityObservation` with its `at` and
`valid_until`; a value without a current observation is `None`, never zero.

`await pipe.wait_first_rtt()` returns once the session committed the first
protocol RTT sample of the pipe's send direction (a carrier RTT estimate or a
QX_PING does not count) and keeps that result for every later call. Cancelling
a wait ends only that wait. A receive-only pipe raises `zmux.PipeDirectionError`.
After `zmux.establish` and `Session.connect`, `session.pipe(0)` is the bootstrap
pipe; `ListenerConfig(on_pipe_attached=f)` calls `f(session, pipe)` for every
bootstrap and Join the listener admitted (`handle_pipe` and the `serve_*`
entries alike).

The session can detect a stalled path earlier when another settled path
shows recent delivery progress. `pipe.health().eligible_for_new_data` describes
scheduling eligibility, while `send.can_carry` describes service. The
before and after values on `PipeHealthChanged` carry the directional
evidence generation and its start when available.

The session controller can replace a binding atomically with
`new_controller.take_over(previous, target=target)`. The `TargetChanged`
event identifies the installed binding, its predecessor and the target
revision. The controller snapshot captures path health and directional
coverage with the member table. A scheduling penalty on a path can leave
coverage intact.
Use `path.quality_reference(...)` to retain a snapshot observation and its
original expiration in `ReplaceIntent(observations=...)`; the inbound direction
(`direction=zmux.PipeHalf.INBOUND`) offers `current_rtt`, `delivery`, `load`,
`queue_delay` (with its `lane`) and `peer_loss`. A reference tells its `source`,
`direction`, `measurement`, `sampled_at` and `valid_until`. The controller
checks that the observation still applies when it uses it. `control.update_eligibility(zmux.EligibilityUpdate(...))` marks a
candidate direction degraded or healthy; each `CandidateQualification`
rests on such a reference, which must expire (`valid_until` set), so
`health` is not accepted there. Capacity events identify the originating binding
and batch. The controller snapshot reports opener and cleanup usage for
the binding and the domain.
`controller.open(target)` returns a session and its control handle. An
empty target can also open a session with `None` as its handle when the
client and peer did not negotiate multipath.
`CarrierCache.retry_metrics(...)` gives the candidate's ordinary and
missing-direction retry timing and whether an attempt holds the key's
in-flight token. `ControllerSnapshot.blocked` names why the controller is held
back with a stable name such as `in_flight`, `confirmation`, `stale_target`,
`cooling`, `recovery_wait`, `peer_retry` or `refusal_backoff`. `control.release()` releases a binding
and preserves confirmed coverage.

`MemberQuota(..., affinity=QuotaAffinity())` keeps a quota on one carrier
candidate at a time. `affinity=None` leaves it off. An unset `return_hold`
means the default 10 minute hold before the quota returns to a better-ranked
candidate. `ReturnHold.after(seconds)` (or a `timedelta`) sets the hold, and
`ReturnHold.never()` turns automatic return off. Each anchor change publishes
`QuotaCarrierChanged`, with its `cause` and, for a failover, the `blocker`.
The controller snapshot's `affinity` gives each quota's anchor and return
candidate. `affinity_switches` counts failovers, returns and removals.
The shared quota-affinity scenario file is read by the three core
implementations (Go, Rust and Java). The Python tests check only the binding
mapping: the configuration, and that events, counters and snapshot fields
reach Python correctly.
`MemberQuota(..., primary_percent=67)` makes that percent of the quota's
matched members primary (at least one) and the others standby in both
directions; the receive side asks the peer. Zero, the default, turns it off,
and a value outside 0..100 raises `ValueError`. A new percent set with
`set_target` rewrites the flags in place. `ControllerSnapshot.roles` lists
each such quota's primary and standby member IDs as `QuotaRoles`.
`SessionController.rekey_candidates({identity: key})` moves registered
candidates to new cache keys, for example after a network change: later
decisions use the new key's experience, while members and attempts keep
reporting to the key they started under. `CarrierCache(rtt_quantizer=f)` maps
an RTT in seconds to the value the score uses, without changing the evidence.
When reporting host performance evidence, `CarrierObservation(rtt=0.0)`
records a measured zero RTT. Omit `rtt` or pass `None` when there is no RTT
sample.

A `CarrierCache` keeps at most `max_entries` keys (4096; `None`: no bound):
past it the least recently used key that no attempt, recovery demand or
healthy member holds is evicted and reads as never seen, and
`cache.stats()` counts entries, pinned entries, evictions and imported rows
skipped for the bound. `import_snapshot` takes at most `import_byte_limit`
bytes (16 MiB) and `import_limit` rows (65536), else
`CarrierCacheLimitError`; an import never evicts a resident key.

A `ShapingBudget` names, as the configuration format does, the accounts
that pay shaping overhead (`ShapingAccount` of a `ShapingBalance`, a
`ShapingWindow` or a `ShapingOpen`, per direction or per pipe), the charges
that say which accounts pay an increment, and the default charge of each unit
class; `ShapingBudget.lightweight()` is the built-in one and
`session.shaping_budget` the one in force. Every entry that takes a shaper
picks the budget the same way: the one given with it, else a bundle's for the
direction this end sends (a client up, a server down), else the built-in
one. `ShapingLimits` only tightens it:
its local accounts are added to the charges of the classes each
`ShapingRequire` lists. `establish(config=...)` samples the client budget once
and carries the configured session and its budget forward to `Session.connect`.
A listener with `SecureServer` samples the selected configuration's budget once
per session and uses that draw for both the Establish reply and the session.
Assigning `None` to `session.shaper` disables shaping and freezes every account.
Load shaping definitions such as L15 using `ShapingBundle.from_json()`.
`session.shaping_stats()` reports committed and
handed-off cover separately, and the readings of every account by name in
`accounts` and `local_accounts`.

## Carrier choice

A carrier choice picks among kinds for paths through reverse proxies and
CDNs: `CarrierChoice.explicit(candidate)` uses one kind and reports its
failure; `CarrierChoice.auto([...])` tries candidates in order of preference
(no early data, no racing), remembers per key in a `CarrierCache` which kinds
passed, and with `max_pipes` above 1 starts on the most robust one and moves
to a preferred kind that joins. `CarrierChoicePolicy` holds the cache, key
and timers. The choice and every try are session events (`CarrierChosen`,
`CarrierCandidate`) and in `session.stats()`. Fragment:

```python
choice = zmux.CarrierChoice.auto(
    [
        zmux.Candidate.websocket(secure_websocket_url, carrier_credential=auth),
        zmux.Candidate.quic(host, port, carrier_credential=auth),
    ]
)
policy = zmux.CarrierChoicePolicy(cache=cache, key="office")
session = await zmux.connect_choice(choice, choice_policy=policy)
print(session.stats().carrier)
```

`PipePool(2, choice=choice, choice_policy=policy)` keeps further members over
the choice's kinds the same way (`session.maintain_pipes(pool)`). The cache
outlives the process as JSON text: `text = cache.snapshot()`, later
`cache.restore(text)`.

## Configuration

`zmux.Config` is a frozen dataclass of keyword fields. A keyword left out
keeps the library's default, which is the field's default; `None` is the
off, no-timeout or unlimited setting of a field that has one (and raises
`ValueError` for any other). Settings that are not values have objects of
their own: `zmux.AUTO` (an automatic cap or a derived value, the default
where a field has it), `zmux.STAGED` (staged unidirectional credit, the
default), `zmux.INHERIT` (a pipe setting that follows the session's, the
default of those, and the unset value of every updatable field of a
`PipeOptions`) and `zmux.CLEAR` (only `Pipe.update` clears a setting; a
`PipeOptions` given `CLEAR` raises `TypeError`). Durations are seconds
(`float`). Fragment:

```python
budget = zmux.MemoryBudget(256 << 20)
config = zmux.Config(
    max_idle_timeout=60.0,
    liveness=zmux.Liveness(keep_alive_period=10.0, probe_interval=None),
    memory_budget=budget,
    max_stream_receive_window=zmux.AUTO,  # the default
    scheduler=zmux.sched.Scheduler.SPREAD_ETA,
)
listener_config = zmux.ListenerConfig(memory_budget=budget)
```

Pass the same budget to share a limit across outgoing sessions and listeners.
Each listener uses its budget for all accepted sessions. With no budget object,
each listener or standalone session gets a private 1 GiB. For unlimited
memory, pass `zmux.MemoryBudget(None)`.

`budget.used()` includes unused reservations. `budget.set_limit(n)` changes
the live limit for every user. A limit below committed bytes raises
`InvalidArgumentError` and leaves `budget.limit()` unchanged. Use
`budget.pressure()` to check the current pressure state. On a running event
loop, `budget.on_pressure(callback)` registers one hook for both entering and
leaving pressure. It receives one frozen `PressureEvent` with `sequence`,
`pressure`, `used` and `limit` at the transition. The sequence starts at one.
While the hook runs only the latest pending transition is kept. Gaps show
how many were replaced.
Calls run outside locks and each finishes before the next starts, including
when the callback is async. Clear the hook with `budget.on_pressure(None)`.

`budget.snapshot()` returns a detached `MemorySnapshot`. Read
`session.stats().memory` for the session's own `SessionMemory` cut.
`core_committed`, `carrier_committed` and `asyncio_committed` divide the
commitment by owner. `asyncio_queued` and `asyncio_flushing` count payload
before handoff. Only bytes admitted by the core enter `send_buffered`.
The budget also reports `pressure_coalesced` across recipients.

`Config(liveness=zmux.Liveness(...))` holds the keep-alive and probe
settings; a running session sets them anew with `session.liveness = ...`.
The other runtime settings of a session are writable properties too. Each
reads back what the session holds (the last assignment, or the configuration
that set it), never fails and still answers after the session ended:
`scheduler` (its name), `quality_band` and `capacity_floor` (`None` while
unset). An invalid value raises `ValueError`. `zmux.QualityBand(rtt=None, rate_ratio=None, min_interval=1.0)`
reports a pipe's quality once its RTT moved by more than `rtt` seconds
(positive) or its rate by more than the factor `rate_ratio` (at least 1; 1
reports every change), at most once per `min_interval` seconds (positive;
`None`: no minimum); a half left `None` reports nothing, a band with both
halves `None` raises `ValueError`, and `session.quality_band = None` turns the
reports off. `zmux.CapacityFloor(rate, recovery_ratio=1.25)` takes a `rate` of
at least 1 and a finite `recovery_ratio` of at least 1. A pipe follows the
session's band by default (`PipeOptions(quality_band=zmux.INHERIT)`, which
`pipe.update(quality_band=zmux.CLEAR)` returns to), has a band of its own
(`quality_band=band`), or is off whatever the session's band is
(`quality_band=None`). Use `config.replace(...)` to derive a variant. The defaults are exported as
constants (`DEFAULT_KEEP_ALIVE_PERIOD`, `DEFAULT_MAX_IDLE_TIMEOUT`,
`DEFAULT_PROBE_JITTER`, `DEFAULT_STANDBY_PROBE`, `DEFAULT_MAX_RECORD_SIZE`,
`DEFAULT_MIN_BACKOFF`, `DEFAULT_MAX_BACKOFF`, `DEFAULT_BACKOFF_JITTER`,
`DEFAULT_MAX_LANES`, `DEFAULT_JOIN_TIMEOUT`, `DEFAULT_RECOVERY_RATIO`,
`DEFAULT_MIN_INTERVAL`; `DEFAULT_LANES` is the QUIC carriers' lane count, a
different default than `DEFAULT_MAX_LANES`, the lanes accepted per inbound
pipe). `zmux.MAX_STREAM_CREDIT` (2**60) is the largest stream
count: pass it as `max_incoming_streams` or `max_incoming_uni_streams` to
let the peer open as many streams as the protocol can count.

Datagram queues are bounded per stream and direction by
`datagram_stream_queue` (32 entries; 0 is the default, `None` unlimited) and
`DatagramConfig.stream_receive_bytes` (512 KiB; 0 is the default, `None`
unlimited); session datagrams are sent at the fixed urgency 3,
and `datagram_receive_queue` bounds the session queue.
`datagram_receive_bytes` (1 MiB) covers all receive queues together,
including stream queues and datagrams awaiting admission.
`session.datagram_stats().receive_drops` reports inbound drops by cause.
Outgoing datagram bytes, queued and in flight with every copy, are bounded
by `datagram_send_bytes` (1 MiB; positive, there is no unbounded setting and 0
raises ValueError).
`session.send_datagram(data)` never waits and drops the oldest queued
datagram when the send queue is full. If every slot is waiting for
a native carrier outcome, the sender raises `DatagramDroppedError`; `await session.send_datagram_wait(data)`
waits for room instead and is cancellation-safe. Keep mutable input stable
until this await completes. Session and stream datagrams reserve space
before copying the payload, including when send options are supplied.
Every queue, the send queue included, also bounds how long datagrams wait
(`datagram_queue_delay`, 0.02 s; `None`: off): once the datagrams leaving
a queue have waited longer for 0.1 s, CoDel drops some as they leave,
counted, so a slow reader gets fresh datagrams instead of stale ones.
`session.path_datagram_size` (and `send.path_datagram_size(context)`) is
the largest payload that leaves as one carrier datagram, a QUIC DATAGRAM as
path MTU discovery sizes it, instead of in a record; `DatagramPathChanged`
reports changes. A packet forwarder uses it as its MTU.

## Streams

`open_bi()` and `open_uni()` wait for stream credit and fix the supplied
`info` and `tlvs` before the first frame. Cancelling an opener withdraws
it from the queue. `try_open_bi()` and `try_open_uni()` open without waiting.
`finish()` ends the sending part, `reset(code)` abandons it and
`recv.stop(code)` asks the peer to stop sending; `reset` and `stop` return at
once, like `asyncio.Transport.abort`; both always take the code. Every
coroutine is cancellation-safe except `write`: a cancelled `write` may have
sent a prefix of its data and says nothing about how much, so reset the
stream rather than write to it again. `await send.write_some(data)` and
`await send.writev(buffers)` wait for funding for the input and then take a
prefix synchronously. A cancelled call takes nothing. `await send.writable()`
quotes ordinary copy room without reserving it. A write sharing an already
funded immutable root can succeed even with no ordinary copy room. `send_capacity()` and
`wait_send_capacity(minimum)` report the flow-control credit instead. `send.try_write(data)` and
`send.try_writev(buffers)` write without waiting (0 when there is no room).
Reading mirrors it: `await recv.wait_readable()` returns `None` once the next
read returns at once, that is when data is readable or the part has ended (a
FIN, a reset, your own `stop`, the session's end), and takes nothing; the end
is reported once, by the read that follows. `recv.try_read(n=65536)` reads
without waiting: the bytes, `None` when nothing is readable now, `b""` once
the stream ended with a FIN and everything was read, and a reset or the
session's end raises as `read` does. Wait, then `try_read`, is a read that a
cancellation cannot lose data from.
Use
`asyncio.timeout()` for deadlines. `send.priority` is writable, and so are the runtime settings of a stream. Each
reads back the value the part holds, never as the session's value it follows:
`send.priority` (a new part holds `zmux.Priority.LOCAL_DEFAULT`, urgency 3 and
incremental; `Priority.WIRE_DEFAULT`, urgency 3 and not incremental, is what
the wire means without a signal; the peer's update overrides the local value if
it comes later), `send.send_buffer`, `send.scheduler` and `send.redundant`
(`None` follows the session), `recv.receive_window` and `recv.peer_priority`
(`None` when none was asked). A reading never fails and never waits: it
answers while a write, `flush` or `wait_send_capacity` holds the part, and so do
`send.send_datagram` and `send.max_datagram_size`. An
assignment does not take the part either: it works meanwhile too, and a
raised `send.send_buffer` wakes a write that waits for room.
`Config.send_buffer` (4 MiB) is shared across sending directions and limits
unsent bytes. Assigning `send.send_buffer` sets the stream's unsent byte
limit with a 16 KiB minimum and preserves accepted writes. Session and
stream statistics report those queued bytes in `send_buffered` and distinct
sent bytes awaiting multipath acknowledgement in `retained`.

`await recv.read_chunk(n)` returns a read-only `memoryview` that keeps the
received buffer alive. Release views when finished with them. If the session
cannot lend another chunk, `BorrowLimitError` leaves the bytes available to
`read()`. `recv.preamble_priority` is the priority the peer put in the stream's opening
preamble (`None` when it sent none), for a relay that copies it to the next
hop. Stream writes accept byte-oriented buffers. Keep the input stable
until `await send.write(data)` completes. It accepts funded prefixes and
cancellation may have sent a prefix. For immutable `bytes` and contiguous
views, the first reservation funds the entire object. Concurrent users of
the same allocation under one budget pay only for their own descriptors
and queue overhead. A divisible write can fall back to a smaller funded
copy. Mutable input is copied only after admission. `write_some` and `writev` return the
accepted count. Vectors are visited in order up to the first short write.
A minimum unit that cannot fit raises `MemoryBudgetError` with
`permanent=True`. Nonwaiting datagram and packet sends report failed
funding as `MemoryBudgetError` and logical overflow as
`DatagramDroppedError` with reason `DatagramDrop.QUEUE_OVERFLOW`.
`DatagramConfig.stream_receive_bytes` bounds each stream per direction.
`recv.try_read_chunk(n)` uses the same receive lease as `read_chunk(n)`.
It returns `None` if it would wait, and an empty view at EOF. The lease stays
alive until the last derived view releases it.

`open_bi` and `accept_bi` give a `BiStream`, which unpacks as `send, recv`.
`await session.open_stream_pair(limit=...)` returns a `(StreamPairReader,
StreamPairWriter)` pair: the reader has the reads of `asyncio.StreamReader`
(`read`, `readexactly`, `readline`, `readuntil`, `at_eof`; `limit` is its
buffer limit), the writer the writes of `asyncio.StreamWriter` (`write`,
`drain`, `close`, `abort(code)`, `wait_closed`); after a failed send every
later write raises that error. Each `writer.write(data)` synchronously funds
the entire input and queue overhead against the session budget. A refused
write raises `MemoryBudgetError` and accepts no bytes. Mutable inputs can
be reused immediately. Use `await writer.drain()` to pace production and
`await writer.stream.write(data)` for divisible inputs after flushing the queue.


```python
reader, writer = await session.open_stream_pair()
writer.write(b"GET /\n")
await writer.drain()
line = await reader.readline()
```

`session.next_event()` and `session.events()` read one event queue,
`session.read_datagram()` and `session.datagrams()` one datagram queue: each
item goes to one reader. Fragment:

```python
async for event in session.events():
    match event:
        case zmux.PipeFailed(pipe=p, failure=why):
            log.warning("pipe %d failed: %s", p, why)
        case zmux.ResumeUnattended():
            log.warning("suspended, and nothing redials")
```

Use `zmux.helpers.splice(a, b)` to relay two bidirectional streams. Each
direction forwards independently until it ends. The call takes ownership of
both sets of halves and returns a coroutine for the relay. A
`SpliceAbort` passed as `abort=` ends the splices sharing it with the first
application code supplied to `abort.abort(code)`. When a session ends, the
relay ends the other side's stream with the session's nonzero application
close code, else `ZMUX_CARRIER_FAILED`: `SpliceEnd.UPSTREAM_LOST` and
`DOWNSTREAM_LOST` report that code as `SpliceDirection.code`.

Use `controlled_splice` or `controlled_splice_packets` and pass `SpliceHooks` as `a_to_b_hooks=` or `b_to_a_hooks=` to transform
forwarded data. A byte splice calls `stream` hooks for bounded byte blocks.
A packet splice calls `capsule` hooks for complete reliable capsules. Both
modes support `datagram` hooks. The hooks run synchronously on the event
loop that created the splice.

```python
from zmux.helpers import SpliceDecision, SpliceHooks, controlled_splice


def drop_prefix(unit):
    unit.append_slice(1)
    return SpliceDecision.replace()


control, run = controlled_splice(a, b, a_to_b_hooks=SpliceHooks(stream=(drop_prefix,)))
result = await run
```

A hook may pass the current group, build ordered replacements, drop the
group, or reset the direction with an application code. `unit.meta` can be
retained. Payload access and replacement building end when the callback
returns. `append_slice` shares the original data, and `append` transfers
a copy of Python `bytes` into a bounded output group. `read()` copies one item.
Passing or replacing can defer submission with `delay=` or `resume=`,
and set an expiry with `timeout=`. Use `SpliceSignal` to release a wait
and `SpliceMirror` to collect bounded diagnostic samples. A copy mirror
returns independent bytes. Lease mode takes a backing bound and can return
a read-only view of a shareable prefix. `SpliceLimits.wait_cap` caps the whole
wait from admission. Enable `datagram_delay` to queue deferred datagrams.

`controlled_splice` and `controlled_splice_packets` return a controller
and the coroutine that drives it. Start the coroutine in an asyncio task
to replace chains at admission boundaries, pause a direction, or inject
typed inputs. Retain a pause token until resuming, and await
`pause.acknowledged()` to observe the safe output boundary. An injection's
receipt reports the sequence, hook generation, status and accepted bytes
and items. Use `on_event` for committed hook replacements, pause acknowledgements
and direction ends. Cancellation can
leave already admitted inputs and forwarded prefixes in place.

`on_progress` (on `splice`, `splice_packets` and the controlled forms)
receives each direction's cumulative completion as a `SpliceProgress`, in
order and never coalesced, and one `final` notification per direction that
equals the result, before the splice returns. It runs on the event loop, so a
slow callback stalls the splice; an exception is reported as unraisable and
detaches the callback of that direction only (`on_event` follows the same
rule).

The direction's `Limiter` declares its maximum atomic grant as
`max_burst_bytes` and reserves bytes for outgoing data. It uses
`acquire(1, k)` for stream chunks, `acquire(n, n)` for complete capsules,
and `try_acquire(n, n)` for the current datagram. A datagram with no grant
is dropped. A transformed datagram group requests one exact grant for the group.
An `acquire` error ends that direction. Each direction of the
result reports forwarded bytes, transformed inputs and outputs, drops,
and its end reason and application code.

When the target accepts bytes, it keeps their limiter grant as a prepayment.
The charge settles on the first complete local carrier handoff. The limiter
gets the grant back if the final handoff opportunity is lost. Use `control.a_to_b.handoffs.snapshot()`
for accepted, pending, handed-off and unsent bytes, refunds after acceptance,
and counts of datagrams first handed off natively or in a record.
`result.a_to_b.handoffs` provides the same live observation after a controlled
or limited direction ends. An untracked direction has `handoffs=None`.
`control.a_to_b.pre_admission_refunded_bytes` also includes grants returned
before acceptance after the direction has ended. The same field on the
result is a snapshot taken at completion.

`await session.open_pipe_stream(info=..., tlvs=...)` opens a carrier stream
and `zmux.adapter.stream_pipe(send, recv)` wraps an accepted one, either a `PipeIo`.

Packet streams: `await session.open_packet_stream(info=..., policy=...)`
opens a stream and `zmux.helpers.PacketStream(send, recv, policy=...)` wraps
an accepted one; each packet goes as a datagram of the stream or as a
DATAGRAM capsule in its bytes, by `zmux.helpers.SendPolicy`
(`PREFER_DATAGRAM`, `STREAM_ONLY`, `DATAGRAM_ONLY`). `send(payload,
context=0)` returns how it left (`zmux.helpers.Sent`), `recv()` a `Packet`
or `None` once the peer called `close()`, and `async for` iterates the
packets; `split()` gives a sender and a receiver for two tasks, `stats()` the
counters. A send cancelled before its capsule was committed to the stream is
withdrawn and sends nothing. `try_send(payload, context=0)` never waits: it
returns `Sent.DATAGRAM`, `Sent.CAPSULE` or `Sent.CAPSULE_QUEUED`, and the
queued packets and datagrams of a stream share
`DatagramConfig.stream_receive_bytes` (512 KiB), dropping the oldest first;
later drops are counted in `stats()`, never reported. A locally
dropped original raises `DatagramDroppedError`, whose `reason` is a
`DatagramDrop`. Packet framing errors sit under
`zmux.PacketError`: `PacketTooLargeError` above `max_packet` (65535 by
default), and `MalformedPacketError` when the peer's bytes were malformed
(the stream is then reset and stopped with `ZMUX_PACKET_ERROR`).
`await zmux.helpers.splice_packets(a, b)` relays two packet streams, sending
a datagram that does not fit the next hop as a capsule. Fragment:

```python
packets = await session.open_packet_stream()
await packets.send(b"ping", context=1)
async for packet in packets:
    print(packet.context, packet.payload)
```

## Closing

`session.close(code=0, reason=b"")` starts the graceful close and returns at
once: the data the streams wrote is sent first, so that the peer reads it
ahead of the code, then CONNECTION_CLOSE, within 1 s. With no arguments it
is a close without error; give an application `code` and `reason` when the
peer should learn why the session ended. `session.abort(code, reason)` ends
the session at once with an application error, draining nothing. Both are
idempotent: the first call decides what is sent, code and reason included,
and an `abort` while a close is still flushing ends it at once. A reason
above 1024 bytes is cut to at most 1024, never inside a UTF-8 character.
`await session.shutdown(code, reason)` sends GOAWAY and closes once the open
streams ended.

`await session.wait_closed()` waits for the session's whole end and returns
the `SessionClosedError` that describes it (it is not raised): it returns
once every pipe's inbound side has ended (the peer read the close and ended
its side) or the linger timeout has passed, so a return before the linger
confirms that the peer read the close. An application that exits right after
`close()` awaits it first. "Delivered, or given up after d" is the caller's
own bound, not an option; the timeout changes nothing in the session:

```python
session.close(0x2A, b"replaced")
try:
    async with asyncio.timeout(5):
        end = await session.wait_closed()
        print(end.code, end.reason, end.remote)
except TimeoutError:
    ...  # not confirmed within 5 s; the linger goes on
```

`async with session:` closes with code 0 and waits on a normal exit; an exit
by an exception starts a close with `zmux.ApplicationErrorCode.ZMUX_CANCELLED`
and an empty reason and returns at once, so the peer can tell it from a
normal end. The same code is what leaving `async with stream:` by an
exception resets a sending part with (a normal exit finishes it; both
return at once); leaving `async with` on a receiving part stops it with code 0
unless it ended (automatic release); a pipe left by an exception is aborted. `async for` over a session, a listener or its
datagrams ends silently only on a clean end (a listener closed here, a
session closed by either application with code 0) and raises the error
otherwise.

On the receiving side, a peer's close does not discard what it sent before:
for up to the linger timeout, streams the application opened or accepted
still deliver the data received ahead of the close and then raise the close's
code and reason, while new streams and writes fail at once. A reader that
pauses longer than the linger loses what it has not read. Only a close the
peer sent starts this read drain; a carrier that just ends gives none. During
it `recv.stop(code)` and `send.reset(code)` raise the session's error (a `stop` still
discards the unread data), and dropping or stopping the last stream with
unread data ends the drain early. The cleanup of `async with` ignores that
error.

Over QUIC (`dial_quic`, `QuicClient`, `serve_quic`, and the HTTP/3 and
WebTransport carriers) the connection is closed only after the zmux close was
delivered or lingered, and with the same application code.

## Multipath and resume

`PipeOptions(hold=True)` joins an attachment held, `Pipe.set_hold(True)` holds one for this end: it stays joined and
probed and carries no traffic in either direction while either end holds it
(`PipeStats.held`, `held_by`; the `PipeHold` event reports each change).
Holding the last attachment that serves suspends the session, or closes it
with `NO_VIABLE_PATH`; `NotNegotiatedError` when multipath is not in use.
`await pipe.wait_held()` returns once this end's hold settled: the peer
applied it and every record already sent on the pipe was acknowledged or
reinjected, so the peer sends no new traffic on it (`PipeStats.hold_settled`;
the `PipeHoldSettled` event). It raises `PipeNotHeldError` when the hold is
not set or is released while waiting; cancelling leaves the hold as it is.
`PipeStats.latest_rtt` and `since_last_rtt` give a pipe's most recent RTT
sample and its age, and `member_id` the member that owns it.

Give both ends `Config(max_pipes=8, pipe_auth=zmux.PipeAuth.psk(key).with_end_to_end())`
(or `PipeAuth.exporter()` over TLS or QUIC; a first pipe from `establish`
needs no `pipe_auth`). Then, fragment:

```python
pipe = await session.add_pipe(
    await zmux.dial_tcp(host, port),
    options=zmux.PipeOptions(send_priority=1, receive_priority=1),
)
pipe.update(weight=2, send_priority=zmux.CLEAR)  # CLEAR: follow the peer again
pipe.options.send_priority  # zmux.INHERIT: unset, as a PipeOptions writes it
```

`add_pipe` returns once the peer attached the pipe (`return_on_reply=True`:
once the Reply is verified, after which `await pipe.wait_attached()` waits for the attachment), within `Config(join_timeout=...)`, and raises
`zmux.JoinRefusedError` when the peer refused the join and
`zmux.DeadlineExceededError` when the bound passed. An attempt that
fails after admission reports its terminal `reason` and preserves the
underlying pipe error, if present, in `__cause__`. A policy change during
admission raises `CapacityChangeError` with kind `Stale`. After a Join has
started, invalidating its policy or closing its session settles the attempt
with kind `Cancelled` or `SessionClosed`. Cancelling the awaiting task
still raises `asyncio.CancelledError`. `PipeOptions` holds every
option of a pipe; `pipe.update(**fields)` is the one way to change the
settings of a live pipe, together: `send_priority`, `receive_priority`,
`send_standby`, `receive_standby`, `weight`, `probation`, `liveness` and
`quality_band`, each left out (kept), `zmux.CLEAR` (cleared) or a value (set).
`PipeOptions` takes the same fields, each `zmux.INHERIT` (unset: the session's
value, the peer's request or the default) unless given a value; `None` is the
off setting of `probation` and `quality_band`, and `CLEAR` is only for
`update`. `pipe.options` reads every option back as the pipe holds it, after
each update exactly what it set or cleared (unset reads `INHERIT`), with
`direction` from this end, the `record_mode` and `key_group` the join used,
and `return_on_reply` as given, so options read from one pipe add another the
same way; a pipe the peer added reads as the join made it, the rest as a
`PipeOptions` default. It never fails, also after the pipe ended. A pipe's own
liveness is `PipeOptions(liveness=zmux.PipeLiveness(...))`.
`await pipe.wait_closed()` waits for a pipe's end, and raises
`zmux.PipeAbortedError` (a subclass of `zmux.PipeGoneError`) when this endpoint removed it abruptly (`pipe.abort()`,
a resource limit, room made for a join); wait before the removal to see it.

Pools: `handle = session.maintain_pipes(zmux.helpers.PipePool(count, dial))` keeps
`count` usable pipes dialled by the async `dial()`, with backoff, rotation
(`rotate_max_bytes`, `rotate_max_age`) and an optional `policy`;
`join=` takes groups of pipes such as `zmux.join_split`, `choice=` a carrier
choice, and `backoff=` a `zmux.Backoff`. `handle.stop()` ends it.

A pool's `policy` is an object with `decide(view)`, the protocol
`zmux.helpers.PoolPolicy`: at each look of the pool it is given a
`zmux.helpers.PoolView` (`members` as `PoolMember`s with `pipe`, `age`, `idle`,
`pipes`, `bytes_sent`, `bytes_received`, `usable` and `replacing`, `failures`,
`since_last_dial` and `dialing`) and returns a `zmux.helpers.PoolDecision`,
whose fields left at their defaults keep the pool's own behaviour: `count`
(the members to keep), `dial_after` (the wait before the next dial, in place
of the backoff's), `retire_pipes` (members to replace now, by `pipe`),
`recheck` (look again within that many seconds) and `liveness` (a
`PipeLiveness` for the pipes dialled from then on). A smaller `count` cancels
dials in progress first, then closes members gracefully, those in
`retire_pipes` first, then the longest idle. `decide` runs on the event loop
that runs `maintain_pipes`, keeps whatever state the object holds, and should
return promptly: no bound is put on it, and one that does not return holds
the looks of its own pool and nothing else. It must not call into the
session. A look is
rejected when `decide` raises or returns anything but a `PoolDecision`: the
pool applies the default decision for it and calls
`PipePool(decision_rejected=f)` with the exception, on the event loop, or,
without `f`, logs it at warning level through the session's logger.
`zmux.helpers.MachinePoolPolicy(json)` is a policy the binding runs natively
from a JSON definition, passed the same way. Its `evaluate(view)` gives the
values the definition evaluates to, unchanged (a `zmux.helpers.PoolEvaluation`),
which is how a policy file is tested; `decide(view)` builds the
`PoolDecision` from them, and a value `PoolDecision` refuses (an idle-probe
interval between 0 and 1 s) is a `ValueError`: that is a rejected look in a
pool.

Resume: with `resume_timeout` set, a session whose pipes are lost waits that
long for a pipe to join again; a `redial` hook dials it, waiting by
`Config(redial_backoff=zmux.Backoff(1.0, 60.0, jitter=0.2))` between
attempts (these are the defaults; `jitter=0` is the fixed schedule). Fragment:

```python
async def redial(direction: zmux.Direction) -> zmux.PipeIo:
    return await zmux.dial_tcp(host, port)


config = zmux.Config(
    pipe_auth=zmux.PipeAuth.psk(key).with_end_to_end(),
    resume_timeout=60.0,
    redial=redial,
    logger=logging.getLogger("zmux"),
)
```

Every Python hook runs on the event loop of its `Config` or `Listener`: the
one running when it is made, else the one running at its first use. Once
that loop closes, hooks are answered at once without it (a deciding hook
refuses, `redial` fails, observed events are dropped and not reported) until the
next use from a running loop binds the object to that loop, so a `Config`
can serve one `asyncio.run` after another.
`tracer` is told every occurrence of an event, each session's in a fixed
backlog of 256 for the loop (an event that finds it full is dropped and
counted in `Tracer.dropped(session, n)`, told before the next event or before
`closed`; `established`, `dropped` and `closed` are never dropped and nothing
follows `closed`), and `logger` is told a session's log lines through a backlog
of 256 per session (a lost line is counted in `SessionStats.log_lines_dropped`). A `Tracer` is told the session's `Session.id`, a
`zmux.SessionId`. Deciding hooks (`authorize_join`,
`allow_record_mode`, `on_reject`, `session_config`, an admission decider)
may be `async` and are cancelled at the library's deadline. A custom
`carrier_credential` is called on the
library's thread that dials; it must be quick.

A suspected leak of a session-level secret is answered by
`await session.replace_pipes()`, which advances the epoch and replaces every
pipe through `redial`; bound it with `asyncio.timeout(seconds)`.

## Admission

`Config(before_active=...)` is called once for each pipe a session accepts,
after its attachment and before its first active record, with an
`ActivePoint`; the engine reads and writes nothing on that carrier until the
hook returns, and an exception retires a Join or ends the session being
accepted. `before_active_timeout` (10 s; `None`: unbounded) fires
`point.cancel`; it never stops the wait. `Config(inbound_join=...)` receives
one `InboundJoin` for each Join that passed `authorize_join`.

`Listener.handle_pipe(pipe)` consumes the carrier on entry. Await it for
bootstrap admission to the accept queue, join confirmation, lane attachment
or refusal. A normal fallback return completes setup successfully; a callback error fails setup. The session owns
the carrier after handoff and can continue I/O after the awaitable returns
or the listener stops serving. Cancelling the awaiting task withdraws an
uncommitted setup synchronously. If handoff has already committed, the task receives the
original success or error, even when cancellation precedes its event-loop delivery.
Once fallback has received a takeover, its
callback retains it until it returns. The callback can take or detach it during
that interval. An untaken, undetached takeover closes on callback return. `await pipe.wait_closed()` waits for the carrier,
its lanes and its workers to release their resources. A stream bridge keeps
its inbound direction alive after outbound EOF. When Rust releases the carrier,
one deadline covers the last write and transport closure. Expiry aborts the
transport. Byte-stream and message-layer bridges acknowledge completion after their pumps and underlying transport close, even if application code retains the Python writer.
For HTTP carriers the same wait includes the carrier’s response tasks and final
exchange acknowledgement. Other carriers on the connection remain independent.

`ListenerConfig(admission=...)` decides on each new carrier at every entry
before anything is answered, and `dial_x(..., carrier_credential=...)` presents
what it checks. A `PrefixAuth` presenter uses a provisioned `PrefixTicket`
and outer `PrefixSchedule`. Tickets are presented as 64 binary bytes or as
unpadded base64url in `Zmux-Prefix-Auth` on head-admitted requests. Both ends
use the same slot length, binding policy and header field. The default
`PrefixBinding.BOUND` binds each presentation to the completed TLS 1.3 or
QUIC handshake. `ENCRYPTED` allows a bearer ticket on encrypted carriers.
`ALLOW_CLEARTEXT` also permits a binary bearer presentation on a cleartext
carrier. An authority redeems each presentation and tracks replay and
single-use state.

```python
# generation and ticket are provisioned to the presenter and authority.
schedule = zmux.PrefixSchedule([generation])
window = zmux.PrefixWindow(30, skew=1)
store = zmux.MemoryPrefixStore([generation], window=window)
store.add_ticket(ticket)
auth = zmux.PrefixAuth(ticket, schedule=schedule, slot_seconds=window.slot_seconds)
listener = zmux.Listener(
    listener_config=zmux.ListenerConfig(admission=zmux.Admission.prefix_auth(store))
)
```

Share the authority across listeners in the admission domain. A custom
`PrefixStore` supplies a cached schedule and async-capable operations for
the floor, ticket lookup, atomic claim, and receipt resolution. The
`PrefixDeadline` carries the monotonic deadline and cancellation state.
Use `reject=` to select how the listener handles rejected presentations.

`Admission(decide, *, peek=N)` takes a decision of your own:
`decide(info, prefix)` gets the `CarrierInfo` and up to `N` first bytes, and
returns an `AdmissionVerdict` (`accept(skip, value=...)`,
`fallback(value=...)`, `STALL`, `CLOSE`, `more(need)`, `DEFER`),
synchronously or `async`. An accept's `value` is the carrier's admitted
value (`session.admitted`, `pipe.admitted`). A carrier credential of your own is any object with
`prefix(info)` and `header(info)` (`zmux.CarrierCredential`).
`Listener(config=..., listener_config=...)` takes the sessions' `Config` and
the listener's own `ListenerConfig`, whose `limits` (a `ListenerLimits`)
hold the initial bounds that `listener.set_limits(...)` changes while it runs
(`listener.limits()` reads them): `max_pending` (1024; `None`: unlimited)
bounds every carrier before it enters a session.
`max_pending_per_source` counts a source by its prefix, the limits'
`source_prefix_v4` (0 to 32; `None`: 32) for IPv4 and `source_prefix_v6`
(0 to 128; `None`: 64) for IPv6, 0 counting a whole family as one source; a
value outside its range raises `ValueError` and changes nothing.
`set_limits` changes the prefixes for carriers that arrive afterwards.
`ListenerConfig(max_unaccepted=...)` (1024; `None`: unlimited) bounds the
sessions that finished establishing and wait for `accept()`; a session that
finishes while the queue is full is refused with `CONNECTION_REFUSED`. Sessions
still establishing and unclassified carriers do not count, and `accept()`
frees its place before it returns.

`listener.drain(reason)` refuses subsequent new sessions in the handshake.
The client receives a `zmux.ConnectionRefusedError` carrying the reason bytes.
Repeating the call updates the reason. `listener.undrain()` accepts new sessions
again until shutdown starts. Established sessions can still join carriers and resume.

Set `Config.join_outcome` to a synchronous or async callback taking the session,
the pipe ID (`PIPE_UNASSIGNED`, 2**62, before allocation) and an exception (or `None` on
attachment). Both endpoints report each eligible join once. Its pipe events
become available after the successful callback returns.

`AdmissionVerdict.fallback()` sends an HTTP request to its adapter's HTTP
handler. `AdmissionVerdict.takeover(value=...)` sends the carrier to
`ListenerConfig(fallback=f)`, replaying the prefix. HTTP writes its accepted
response head first. Both the admission total and its variant count `takeover`
when the carrier reaches the host. Without a byte-stream target the stall outcome counts.
Python exposes the byte-stream target through `ListenerConfig.fallback`.
The HTTP adapter's Next handler has no public Python callback. Rust's
blocking listener does not accept admission or Tokio fallback configuration.
The callback receives a `zmux.Takeover`. It reads
`takeover.value`, `info`, `framing` and `replayed`, and takes the carrier
with `into_pipe()` (every capability kept, the bytes read replayed first) or,
when message-framed, `into_messages()` (full duplex: one task may wait in
`read_message()` while another calls `write_message()`). Once `f` returns, what it did not
take is closed, and so is what the adapter holds (the QUIC connection, the
WebTransport session, the HTTP response) unless `f` called
`takeover.detach()` to serve it on another task:

```python
async def fallback(t: zmux.Takeover) -> None:
    t.detach()
    asyncio.create_task(serve_web(t.value, t.into_pipe().into_stream()))
```

`Liveness(dead_timeout=None)` (and `PipeLiveness(dead_timeout=None)` for one
pipe) turns stall-based pipe failure off: a stalled pipe is still avoided,
reinjected and probed, but fails only on its carrier's error or end. It is
off by default on a carrier that reports its own failure
(`PipeIo.reports_failure`, set on streams of an outer session).

`ListenerConfig(inbound_transform=f)` runs `f(pipe, hint)` for every carrier
after its admission and goes on with the carrier it returns. Fragment:

```python
async def tls(reader, writer):
    await writer.start_tls(server_context)
    return reader, writer


async def transform(pipe, hint):
    pipe = await pipe.wrap(tls, server_side=True)
    pipe.write_overhead = 22
    return pipe


listener = zmux.Listener(
    listener_config=zmux.ListenerConfig(inbound_transform=transform)
)
```

## Secure carrier

`zmux.establish` runs the secure carrier's handshake on a carrier; a
listener runs the server's side with `secure_server`. Joins then take their
keys from it. Fragment:

```python
config = zmux.Config(max_pipes=4)  # the secure carrier is the join source
handle, psk = zmux.adapter.derive_handle_psk(secret, b"my-domain")
listener = zmux.Listener(
    config=config,
    listener_config=zmux.ListenerConfig(
        secure_server=zmux.SecureServer(gate, node_key)  # a zmux.StaticKey
    ),
)

pipe, peer = await zmux.establish(
    await zmux.dial_tcp(host, port),
    verifier=zmux.PinVerifier(key_id),
    handle=handle,
    psk=psk,
)
session = await zmux.Session.connect(pipe, config=config)
```

`gate` is any object with `resolve(handle, source)` returning a
`zmux.Resolution(psk, static_key=None)`, `credential(handle, profile,
local_context, source, server_key_id)` and `commit(handle, peer, source)`. A
verifier is any object with `verify(input)` returning a `VerifyVerdict`, or
raising `VerifyRejectedError` or `VerifyUnavailableError`; each callback may
be synchronous or `async`. `signer=` takes a `zmux.SigningKey` (of
`zmux.KeyAlg.MLDSA44`) or any object with `proof_key` and `sign(message)`.
`max_app_data` bounds the peer's handshake application data (256 bytes;
`None`: no bound beyond the message).

A node's static key is a `zmux.StaticKey`: `StaticKey.generate()` (which
raises `SecureCarrierError` with `kind == "random_failed"` when the operating
system's random source fails), `StaticKey.from_scalar(32 bytes)`, and the
properties `public_key` and `scalar`. A server takes one in
`SecureServer(gate, static_key)`; a Handle gets its own server key from
`Resolution.static_key` (the `static_key` of the server is then the optional
default, and a Profile without a Handle needs it), and `server_key_id`, also
`Peer.server_key_id`, is the `KeyId` of the key the handshake used; a client gives `establish(static_key=...)`,
and without one uses a key generated once per process. `zmux.static_key_id(key.public_key)`
is the `KeyId` a `PinVerifier` pins. A handshake a verifier rejects raises
`zmux.CredentialsFailedError`, any other failure of the secure carrier
`zmux.SecureCarrierError`; both carry the secure carrier's error class as a
string in `kind` (`"credentials_failed"`, `"random_failed"`, ...), and `code`
stays what it is everywhere else, a wire error code (`None` here: an error
class is not on the wire). `CredentialsFailedError` is raised only by the side
that judged the peer: a client whose verifier rejected the server or could not
decide, whose required proof failed, or whose `require_pq_auth` did not hold,
fails `establish` with it. A server that judges a client the same way closes
that carrier, reports it to `ListenerConfig(on_reject=...)` and the
statistics, and raises nothing; `RejectInfo.reason` is then
`"credentials_failed"` (its verifier rejected the client), `"proof"` (a
required proof is missing or wrong) or `"pq_auth_required"`, and `"auth"` only
for a failed AEAD or Confirm. For credential refusals, `RejectInfo.error`
is a `CredentialsFailedError` with the stable `kind` and the specific
`reason`. A client-side Python verifier's exception is the
`__cause__` of the credential error. A verifier that could not decide closes the
carrier without an `on_reject` call. The side whose credentials were refused
learns nothing from the wire: its carrier just ends.

## Errors

Every error class zmux defines derives from `zmux.ZmuxError` (with `kind`, what
happened; `retryable`; and `code`, only a wire error code, `None` without one) and, where one fits, from the built-in exception for
the same condition. The end of a session is `SessionClosedError` (a
`ConnectionError`) with the subclasses `ApplicationClosedError`,
`TransportClosedError`, `IdleTimeoutError`, `HandshakeTimeoutError`,
`ResumeTimeoutError`, `PipesLostError` and `ResumeFailedError`: it is never a `TimeoutError`, so code that retries
timed-out operations does not retry on it. `DeadlineExceededError` (a
`TimeoutError`) is a bound the library applies, such as `join_timeout`, and
the object stays usable; your own `asyncio.timeout` raises its own
`TimeoutError`. `StreamResetError` and `StreamStoppedError` are
`ConnectionError`s; `StreamClosedError` and `ListenerClosedError` say that
this end closed the stream direction or listener; `IncompleteReadError` is an
`asyncio.IncompleteReadError` (the one `StreamPairReader` raises too);
`InvalidArgumentError`, `PreambleTooLargeError` and `DuplicateUndecidedError`
(`resolve_duplicate` could not decide) are `ValueError`s, as are
the mistakes the binding finds in an argument. Errors are classified by what
happened, not by the call (`GoingAwayError` and `StreamRejectedError` are
stream errors wherever they are raised). Fragment:

```python
try:
    await recv.read_to_end()
except zmux.ApplicationClosedError as e:
    print("closed by", "peer" if e.remote else "us", e.code)
except (zmux.ResumeTimeoutError, zmux.PipesLostError) as e:
    print("lost; last pipe:", e.__cause__)
```

QUIC uses the Rust Quinn adapter. A connection's first bidirectional stream
uses the listener's byte-stream fallback. On HTTP, a normal Fallback uses
the HTTP handler (404 on the built-in Python server). Takeover hands the
carrier to the byte-stream target after the accepted response head is flushed.

`AdmissionVerdict.more(need)` reads a longer prefix up to `max_peek` under
the same peek deadline. Mark a verdict with `.labelled("service")` to group
it in `Listener.variant_stats()`. With `fallback_on_peek_timeout=True`, a
byte stream with a partial prefix is replayed to the fallback. Without a
target it stalls. `peek_timeout` and `stall` share one convention: `zmux.AUTO`
(the default) draws the value at random, a number (a `(min, max)` pair for
`stall`) fixes it, and `peek_timeout=None` sets no peek timeout. A stall is
always bounded, so `stall=None` raises TypeError. Behavior change:
`peek_timeout=None` and `stall=None` used to draw at random; pass
`zmux.AUTO` (or omit them) for that now. HTTP request bodies, message-framed carriers and late
decision callbacks close on timeout.

## Early data

Only carrier early data (QUIC 0-RTT, TLS 1.3 early data) toward a plain QMux
peer exists: a zmux endpoint never sends application early data, and a
remembered parameter block with `zmux_family` is not used for it. QUIC 0-RTT:
keep one `QuicClient(tls, zero_rtt=True)` with
`Config(carrier_early_data=True)` and `serve_quic(..., zero_rtt=True)` with
the same `Config` option. A server processes a plain QMux client's early
STREAM frames only with the carrier's evidence that the accepted 0-RTT data
is bound to a plain QMux resumption context: `serve_quic(...,
zero_rtt=True, plain_qmux_resumption=True)`, the host's assertion for a
resumption context shared with plain QMux peers alone. Without it every
application frame of early data closes the session with a protocol
violation. If the carrier rejects the data, it is sent again after the
handshake (`Session.early_data` is `EarlyDataState.REJECTED`). Early data
can be replayed, so servers should refuse non-idempotent requests on
replayable streams. Fragment:

```python
async for send, recv in session:
    if recv.is_replayable and not idempotent(recv.preamble.info):
        recv.stop(1)
        send.reset(1)
        continue
    ...
```

License: Apache-2.0.
