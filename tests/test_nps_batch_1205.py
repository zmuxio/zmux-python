"""The nps batch of 2026-12: settled holds, per-pipe RTT, candidate rekeying,
per-Handle server keys and the cache's RTT quantizer."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Callable
from typing import Any

import pytest
import zmux
from test_nps_z_batch import multipath
from zmux import PipeStats

NODE = zmux.StaticKey.from_scalar(hashlib.sha256(b"node").digest())
OTHER = zmux.StaticKey.from_scalar(hashlib.sha256(b"other").digest())
HANDLE_A, PSK_A = zmux.adapter.derive_handle_psk(b"a" * 32, b"batch")
HANDLE_B, PSK_B = zmux.adapter.derive_handle_psk(b"b" * 32, b"batch")


def pstats(pipe: zmux.Pipe) -> PipeStats:
    stats = pipe.stats()
    assert stats is not None
    return stats


async def next_event[E: zmux.Event](session: zmux.Session, kind: type[E]) -> E:
    while True:
        event = await asyncio.wait_for(session.next_event(), 5)
        assert event is not None
        if isinstance(event, kind):
            return event


# ---- C: settled holds ----------------------------------------------------------------------------


async def test_wait_held_without_a_hold_raises() -> None:
    async with multipath() as (client, _server, addr):
        pipe = await client.add_pipe(await zmux.dial_tcp(*addr))
        await pipe.wait_attached()
        with pytest.raises(zmux.PipeNotHeldError) as error:
            await pipe.wait_held()
        assert isinstance(error.value, zmux.PipeError)
        assert pstats(pipe).hold_settled is False


async def test_wait_held_settles_and_a_release_clears_it() -> None:
    async with multipath() as (client, _server, addr):
        pipe = await client.add_pipe(await zmux.dial_tcp(*addr))
        await pipe.wait_attached()
        pipe.update(hold=True)
        async with asyncio.timeout(5):
            await pipe.wait_held()
        assert pstats(pipe).hold_settled is True
        event = await next_event(client, zmux.PipeHoldSettled)
        assert event.pipe == pipe.id and event.held_by == frozenset({"local"})
        pipe.update(hold=False)
        assert pstats(pipe).hold_settled is False
        with pytest.raises(zmux.PipeNotHeldError):
            await pipe.wait_held()


async def test_wait_held_is_cancel_safe_and_a_release_ends_the_wait() -> None:
    async with multipath() as (client, _server, addr):
        pipe = await client.add_pipe(await zmux.dial_tcp(*addr))
        await pipe.wait_attached()
        pipe.update(hold=True)
        waiting = asyncio.ensure_future(pipe.wait_held())
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        assert pstats(pipe).held_by == frozenset({"local"})
        async with asyncio.timeout(5):
            await pipe.wait_held()
        pipe.update(hold=False)
        with pytest.raises(zmux.PipeNotHeldError):
            await pipe.wait_held()


# ---- D: per-pipe RTT -----------------------------------------------------------------------------


async def test_pipe_stats_carry_the_latest_rtt_and_the_member() -> None:
    async with multipath() as (client, _server, addr):
        pipe = await client.add_pipe(await zmux.dial_tcp(*addr))
        await pipe.wait_attached()
        async with asyncio.timeout(5):
            await pipe.wait_first_rtt()
        stats = pstats(pipe)
        assert stats.latest_rtt is not None and stats.latest_rtt > 0
        assert stats.since_last_rtt is not None and stats.since_last_rtt >= 0
        assert stats.member_id is None or isinstance(stats.member_id, int)
        fresh = pstats(await client.add_pipe(await zmux.dial_tcp(*addr)))
        assert (fresh.latest_rtt is None) == (fresh.since_last_rtt is None)


# ---- B: candidate rekeying -----------------------------------------------------------------------


def candidate(identity: str, key: str) -> zmux.control.Candidate:
    async def dial(request: zmux.OpenRequest) -> tuple[zmux.PipeIo]:
        raise OSError("not dialled")

    return zmux.control.Candidate.custom(
        "streaming",
        layout=(zmux.AttachmentSpec(zmux.Directions.BOTH),),
        open=dial,
    ).with_identity(identity, cache_key=key)


async def test_rekey_candidates_is_atomic_and_validated() -> None:
    controller = zmux.control.SessionController(
        "rekey", candidates=[candidate("one", "net-a"), candidate("two", "net-a")]
    )
    controller.rekey_candidates({"one": "net-b", "two": "net-b"})
    with pytest.raises(zmux.control.SessionControllerError):
        controller.rekey_candidates({"one": "net-c", "missing": "net-c"})
    with pytest.raises(zmux.control.SessionControllerError):
        controller.rekey_candidates({"one": ""})
    controller.rekey_candidates({})
    controller.close()
    with pytest.raises(zmux.control.SessionControllerError):
        controller.rekey_candidates({"one": "net-d"})


async def test_rekey_candidates_moves_the_experience_namespace() -> None:
    cache = zmux.control.CarrierCache()
    controller = zmux.control.SessionController(
        "rekey-cache", candidates=[candidate("one", "net-a")], cache=cache
    )
    source = cache.register_report_source("net-a", kind="streaming")
    assert cache.report(source, sequence=1, outcome=zmux.control.CacheOutcome.FAILED)
    controller.rekey_candidates({"one": "net-b"})
    assert cache.score("net-a", kind="streaming").attempts == 1
    assert cache.score("net-b", kind="streaming").attempts == 0
    controller.close()
    await controller.done()


# ---- cache: RTT quantizer ------------------------------------------------------------------------


def scored(quantizer: Callable[[float], float] | None, rtt: float) -> float:
    cache = zmux.control.CarrierCache(rtt_quantizer=quantizer)
    source = cache.register_report_source("key", kind="streaming")
    observation = zmux.control.CarrierObservation(rtt=rtt, valid_for=60.0)
    assert cache.report(
        source,
        sequence=1,
        outcome=zmux.control.CacheOutcome.PERFORMANCE,
        observation=observation,
    )
    return cache.score("key", kind="streaming").score


def test_rtt_quantizer_buckets_the_score_and_not_the_evidence() -> None:
    def bucket(rtt: float) -> float:
        return round(rtt * 100) / 100

    assert scored(bucket, 0.061) == scored(bucket, 0.059)
    assert scored(None, 0.061) != scored(None, 0.059)
    assert scored(lambda _: 0.0, 0.061) == scored(None, 0.061)


@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_rtt_quantizer_failures_score_the_rtt_unchanged() -> None:
    def broken(_: float) -> float:
        raise RuntimeError("quantizer")

    assert scored(broken, 0.061) == scored(None, 0.061)
    with pytest.raises(TypeError):
        zmux.control.CarrierCache(rtt_quantizer=5)  # type: ignore[arg-type]


# ---- E: per-Handle server keys -------------------------------------------------------------------


class KeyGate:
    """Handle A has its own server key, handle B uses the default."""

    def __init__(self, keys: dict[bytes, zmux.StaticKey | None]) -> None:
        self.keys = keys
        self.credential_ids: list[bytes] = []
        self.committed: list[zmux.Peer] = []

    def resolve(self, handle: bytes, source: object) -> zmux.Resolution:
        psk = PSK_A if handle == HANDLE_A else PSK_B
        return zmux.Resolution(psk, self.keys[handle])

    def credential(
        self,
        handle: bytes,
        profile: int,
        local_context: bytes,
        source: object,
        server_key_id: bytes,
    ) -> tuple[int, bytes] | None:
        self.credential_ids.append(server_key_id)
        return None

    def commit(self, handle: bytes, peer: zmux.Peer, source: object) -> str:
        self.committed.append(peer)
        return "ok"


class Pin:
    def __init__(self, key: zmux.StaticKey) -> None:
        self.key_id = zmux.static_key_id(key.public_key)

    async def verify(self, request: zmux.VerifyInput) -> zmux.VerifyVerdict:
        if zmux.static_key_id(request.peer_static) != self.key_id:
            raise zmux.VerifyRejectedError("not the pinned key")
        return zmux.VerifyVerdict(zmux.Principal("static_key", request.peer_static))


async def establish_against(
    server: zmux.SecureServer,
    handle: bytes,
    psk: bytes,
    pin: zmux.StaticKey,
    committed: list[zmux.Peer] | None = None,
) -> zmux.Peer:
    want = len(committed) + 1 if committed is not None else 0
    async with zmux.Listener(
        listener_config=zmux.ListenerConfig(secure_server=server)
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            _pipe, peer = await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=Pin(pin),
                handle=handle,
                psk=psk,
            )
            # The gate's commit runs after message 3, while the listener is open.
            while committed is not None and len(committed) < want:
                await asyncio.sleep(0.01)
        return peer


async def test_each_handle_gets_its_own_server_key() -> None:
    gate = KeyGate({HANDLE_A: OTHER, HANDLE_B: None})
    server = zmux.SecureServer(gate, NODE)
    a = await establish_against(server, HANDLE_A, PSK_A, OTHER, gate.committed)
    b = await establish_against(server, HANDLE_B, PSK_B, NODE, gate.committed)
    assert a.static_key == OTHER.public_key and b.static_key == NODE.public_key
    other_id = zmux.static_key_id(OTHER.public_key)
    node_id = zmux.static_key_id(NODE.public_key)
    assert gate.credential_ids == [other_id, node_id]
    assert [p.server_key_id for p in gate.committed] == [other_id, node_id]


async def test_a_wrong_pin_fails_for_a_handle_key() -> None:
    server = zmux.SecureServer(KeyGate({HANDLE_A: OTHER, HANDLE_B: None}), NODE)
    with pytest.raises(zmux.CredentialsFailedError):
        await establish_against(server, HANDLE_A, PSK_A, NODE)


async def test_without_a_default_key_a_handle_needs_its_own() -> None:
    gate = KeyGate({HANDLE_A: OTHER, HANDLE_B: None})
    server = zmux.SecureServer(gate)
    peer = await establish_against(server, HANDLE_A, PSK_A, OTHER)
    assert peer.static_key == OTHER.public_key
    rejected: list[zmux.RejectInfo] = []

    def on_reject(info: zmux.RejectInfo) -> zmux.RejectAction:
        rejected.append(info)
        return zmux.RejectAction.CLOSE

    async with zmux.Listener(
        listener_config=zmux.ListenerConfig(secure_server=server, on_reject=on_reject)
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            with pytest.raises(zmux.ZmuxError):
                await zmux.establish(
                    await zmux.dial_tcp(*addr),
                    verifier=Pin(NODE),
                    handle=HANDLE_B,
                    psk=PSK_B,
                )
    # A Handle whose resolution names no key, with no default, is a gate error
    # that keeps its cause.
    assert [r.reason for r in rejected] == ["gate_error"]
    assert isinstance(rejected[0].error, ValueError)
    assert "no static key" in str(rejected[0].error)


def test_a_default_key_is_required_for_a_profile_without_handle() -> None:
    gate: Any = KeyGate({})
    zmux.SecureServer(gate, NODE, accepted_profiles=[4, 5])
    with pytest.raises(ValueError):
        zmux.SecureServer(gate, accepted_profiles=[4, 5])
    with pytest.raises(ValueError):
        zmux.SecureServer(gate, zmux.StaticKey.from_scalar(bytes(32)))


def test_datagram_send_bytes_and_copy_counters() -> None:
    import zmux

    assert zmux.Config().datagram.send_bytes == 1 << 20
    assert "send_bytes" in zmux.DatagramConfig.__dataclass_fields__
    assert "open_fence" not in zmux.DatagramReplicaDegradation._fields
    fields = zmux.SessionStats.__annotations__
    for name in (
        "datagram_copy_budget_dropped",
        "datagram_copy_path_dropped",
        "datagram_copy_independence_dropped",
    ):
        assert name in fields
