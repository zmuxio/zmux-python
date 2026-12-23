"""The nps batch of 2026-12: settled holds, per-pipe RTT, candidate rekeying,
per-Handle server keys and the cache's RTT quantizer."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Callable
from typing import Any

import pytest
import zmux
from test_next_batch import addition
from test_nps_z_batch import multipath, pooled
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

    return zmux.control.Candidate(identity, "streaming", dial).with_identity(
        identity, cache_key=key
    )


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


# ---- Member claims -------------------------------------------------------------------------------


def claims_target(revision: int, count: int) -> zmux.control.SessionTarget:
    quota = zmux.control.MemberQuota(
        "q",
        count=count,
        directions=zmux.Directions.BOTH,
        candidates=(zmux.control.TargetCandidate("a"),),
    )
    group = zmux.control.GroupTarget("g", quotas=(quota,))
    return zmux.control.SessionTarget(revision, groups=(group,))


def claims_controller(domain: str) -> zmux.control.SessionController:
    async def dial(_: zmux.OpenRequest) -> tuple[zmux.PipeIo]:
        raise AssertionError("the claimed pipes fill the quota")

    candidate = zmux.control.Candidate("a", "streaming", dial)
    return zmux.control.SessionController(domain, candidates=[candidate])


@pytest.mark.parametrize("layout", [(), (zmux.AttachmentSpec(zmux.Directions.BOTH),)])
async def test_a_claim_only_candidate_is_never_opened(
    layout: tuple[zmux.AttachmentSpec, ...],
) -> None:
    candidate = zmux.control.Candidate("a", "streaming", layout=layout)
    controller = zmux.control.SessionController("claim-only", candidates=[candidate])
    async with zmux.Listener(config=pooled()) as listener, asyncio.timeout(20):
        pipe = await zmux.dial_tcp(*await listener.serve_tcp("127.0.0.1", 0))
        pipe.carrier_kind = "streaming"
        client = await zmux.Session.start(pipe, role=zmux.Role.CLIENT, config=pooled())
        try:
            change = addition(client)
            with pytest.raises(ValueError, match="no opener"):
                change.start_member(0, open=candidate)
            change.cancel()

            control = controller.manage(
                client,
                target=claims_target(1, 2),
                claims=[zmux.control.MemberClaim("a", (0,), keep=True)],
            )
            while control.snapshot().blocked != "no_eligible_candidate":
                await asyncio.sleep(0.01)
            (member,) = client.membership.capacity().members
            assert (member.candidate, member.kept) == ("a", True)
            control.release()
        finally:
            client.abort(0)
            controller.close()
            await controller.done()


async def test_a_controller_claims_pipes_of_the_host() -> None:
    claim = zmux.control.MemberClaim
    async with zmux.Listener(config=pooled()) as listener, asyncio.timeout(20):
        addr = await listener.serve_tcp("127.0.0.1", 0)

        async def dial() -> zmux.PipeIo:
            pipe = await zmux.dial_tcp(*addr)
            pipe.carrier_kind = "streaming"
            return pipe

        async def add() -> zmux.Pipe:
            pipe = await client.add_pipe(await dial())
            await pipe.wait_attached()
            return pipe

        client = await zmux.Session.start(
            await dial(), role=zmux.Role.CLIENT, config=pooled()
        )
        first = await add()

        def candidates() -> list[str | None]:
            return [m.candidate for m in client.membership.capacity().members]

        old = claims_controller("claims-old")
        new = claims_controller("claims-new")
        try:
            for bad, kind in (
                (claim("none", (first.id,)), "NoEligibleCandidate"),
                (claim("a", (1 << 20,)), "UnknownPipe"),
                (claim("a", ()), "Invalid"),
            ):
                with pytest.raises(zmux.control.SessionControllerError) as error:
                    old.manage(
                        client,
                        target=claims_target(1, 2),
                        claims=[claim("a", (0,)), bad],
                    )
                assert error.value.kind == kind
                assert candidates() == [None, None]
            with pytest.raises(ValueError, match="pipe=-1"):
                old.manage(
                    client, target=claims_target(1, 2), claims=[claim("a", (-1,))]
                )

            control = old.manage(
                client,
                target=claims_target(1, 2),
                claims=(claim("a", (pipe,)) for pipe in (0, first.id)),
            )
            assert candidates() == ["a", "a"]
            second = await add()
            control.set_target(claims_target(2, 3))
            control.claim(claim("a", (second.id,)))
            control.claim(claim("a", (second.id,)))
            assert candidates() == ["a", "a", "a"]

            third = await add()
            successor = new.take_over(
                control, target=claims_target(1, 4), claims=[claim("a", (third.id,))]
            )
            assert candidates() == ["a"] * 4
            with pytest.raises(zmux.control.SessionControllerError) as error:
                control.claim(claim("a", (0,)))
            assert error.value.kind == "StaleBinding"
            # The host keeps the first member, then takes it back.
            successor.claim(claim("a", (0,), keep=True))
            successor.set_target(claims_target(2, 3))
            members = client.membership.capacity().members
            assert [m.kept for m in members] == [True, False, False, False]
            with pytest.raises(zmux.control.SessionControllerError) as error:
                successor.unclaim(1 << 20)
            assert error.value.kind == "UnknownMember"
            with pytest.raises(ValueError, match="member=-1"):
                successor.unclaim(-1)
            successor.unclaim(members[0].id)
            successor.unclaim(members[0].id)
            first_member = client.membership.capacity().members[0]
            assert (first_member.id, first_member.candidate, first_member.kept) == (
                members[0].id,
                None,
                False,
            )
            successor.release()
        finally:
            client.abort(0)
            old.close()
            new.close()
            await old.done()
            await new.done()
