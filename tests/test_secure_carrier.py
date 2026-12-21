"""Establish, the unified Join, record modes and on_reject."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
from contextlib import AsyncExitStack, suppress

import pytest
import zmux
from support import CallbackSignal
from support import direction_budget
from support import WATCHDOG, round_trip
from support import echo_session
from support import until
from support import LOOPBACK, Tls, start_pending

NODE = zmux.StaticKey.from_scalar(hashlib.sha256(b"node").digest())
HANDLE, PSK = zmux.adapter.derive_handle_psk(b"s" * 32, b"tests")
CONFIG = zmux.Config(multipath=zmux.MultipathConfig(steady_attachments=4))


@pytest.mark.parametrize("handed_off", [False, True])
async def test_quic_service_stops_admission_and_waits(
    tls: Tls, handed_off: bool
) -> None:
    server_tls, client_tls = tls
    async with asyncio.timeout(WATCHDOG), zmux.Listener() as listener:
        endpoint = await zmux.QuicServer.bind(LOOPBACK, tls=server_tls)
        accepting = asyncio.create_task(endpoint.accept(listener))
        try:
            connection = await zmux.QuicClient(client_tls).dial(*endpoint.local_addr)
            try:
                service = await accepting
                assert service is not None
                waiting = await start_pending(service.wait)
                waiting.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await waiting
                if handed_off:
                    client = await zmux.Session.start(
                        await connection.open_pipe(zmux.OpenRequest()),
                        role=zmux.Role.CLIENT,
                    )
                    peer = await listener.accept()
                    try:
                        service.stop_admission()
                        send, _ = await client.open_bi()
                        await send.write(b"handed off")
                        _, recv = await peer.accept_bi()
                        assert await recv.read_exact(10) == b"handed off"
                    finally:
                        client.abort(0)
                        peer.abort(0)
                        await asyncio.gather(client.wait_closed(), peer.wait_closed())
                else:
                    service.stop_admission()
                service.stop_admission()
                await asyncio.gather(service.wait(), service.wait())
            finally:
                connection.close()
        finally:
            endpoint.close()
            accepting.cancel()
            await asyncio.gather(accepting, return_exceptions=True)


class Gate:
    def __init__(self, psk: bytes = PSK, cred: tuple[int, bytes] | None = None):
        self.psk = psk
        self.cred = cred
        self.committed: list[zmux.Peer] = []
        self.notifications = CallbackSignal()

    def resolve(self, handle: bytes, source: object) -> zmux.Resolution:
        assert handle == HANDLE
        return zmux.Resolution(self.psk)

    async def credential(
        self,
        handle: bytes,
        profile: int,
        local_context: bytes,
        source: object,
        server_key_id: bytes,
    ) -> tuple[int, bytes] | None:
        return self.cred

    def commit(self, handle: bytes, peer: zmux.Peer, source: object) -> str:
        self.committed.append(peer)
        self.notifications.notify()
        return "client 1"


class Trusting:
    """A host's verifier, `async`: remembers the input it was shown."""

    seen: zmux.VerifyInput | None = None

    async def verify(self, request: zmux.VerifyInput) -> zmux.VerifyVerdict:
        self.seen = request
        return zmux.VerifyVerdict(zmux.Principal("static_key", request.peer_static))


async def echo(listener: zmux.Listener) -> None:
    tasks: set[asyncio.Future[None]] = set()
    async for session in listener:
        task = asyncio.ensure_future(_serve(session))
        tasks.add(task)
        task.add_done_callback(tasks.discard)


async def _serve(session: zmux.Session) -> None:
    with suppress(zmux.ZmuxError):
        await echo_session(session)


async def test_establish_join_and_modes() -> None:
    gate = Gate()
    async with zmux.Listener(
        config=CONFIG,
        listener_config=zmux.ListenerConfig(
            secure_server=zmux.SecureServer(gate, NODE)
        ),
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        server = asyncio.ensure_future(echo(listener))
        verifier = Trusting()
        async with asyncio.timeout(10):
            pipe, peer = await zmux.establish(
                await zmux.dial_tcp(*addr), verifier=verifier, handle=HANDLE, psk=PSK
            )
            assert verifier.seen is not None
            assert verifier.seen.role is zmux.Role.SERVER
            assert verifier.seen.psk_identity == HANDLE
            assert peer.static_key == verifier.seen.peer_static
            assert peer.static_key == NODE.public_key
            assert peer.record_mode is zmux.RecordMode.SEALED
            assert peer.pq_confidential and not peer.pq_authenticated
            # A pin of what was seen passes, and a wrong one does not.
            again, _ = await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=zmux.PinVerifier(zmux.static_key_id(peer.static_key)),
                handle=HANDLE,
                psk=PSK,
            )
            del again
            with pytest.raises(zmux.CredentialsFailedError) as refused:
                await zmux.establish(
                    await zmux.dial_tcp(*addr),
                    verifier=zmux.PinVerifier(bytes(32)),
                    handle=HANDLE,
                    psk=PSK,
                )
            assert isinstance(refused.value, zmux.SecureCarrierError)
            assert refused.value.kind == "credentials_failed"
            assert refused.value.code is None
            async with await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=CONFIG
            ) as session:
                assert session.info.weakest_record_mode is zmux.RecordMode.SEALED
                await round_trip(session)
                extra = await session.add_pipe(
                    await zmux.dial_tcp(*addr),
                    options=zmux.PipeOptions(
                        record_mode="sealed", key_group=zmux.KeyGroup.X25519
                    ),
                )
                await extra.wait_joined()
                await round_trip(session, b"x" * 100_000)
                stats = session.stats()
                assert stats.join_failures == 0
                assert stats.join_batch_dropped == 0
                assert any(
                    p.record_mode is zmux.RecordMode.SEALED
                    for p in session.observation.pipe_stats()
                )
        server.cancel()
    assert gate.committed


async def test_established_carrier_supplies_the_join_secret() -> None:
    client_cfg = CONFIG.replace(
        multipath=dataclasses.replace(
            CONFIG.multipath, pipe_auth=zmux.PipeAuth(exporter=True)
        )
    )
    server_cfg = CONFIG.replace(
        multipath=dataclasses.replace(
            CONFIG.multipath, pipe_auth=zmux.PipeAuth(psk=bytes(32))
        )
    )
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            config=server_cfg,
            listener_config=zmux.ListenerConfig(
                secure_server=zmux.SecureServer(Gate(), NODE)
            ),
        ) as listener,
        AsyncExitStack() as sessions,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        pipe, _ = await zmux.establish(
            await zmux.dial_tcp(*addr), verifier=Trusting(), handle=HANDLE, psk=PSK
        )
        client = await sessions.enter_async_context(
            await zmux.Session.start(pipe, role=zmux.Role.CLIENT, config=client_cfg)
        )
        server = await sessions.enter_async_context(await listener.accept())
        assert (
            client.info.weakest_record_mode
            is server.info.weakest_record_mode
            is zmux.RecordMode.SEALED
        )
        extra = await client.add_pipe(await zmux.dial_tcp(*addr))
        await extra.wait_attached()
        assert listener.stats().joins == 1


async def test_an_established_carrier_has_its_bootstrap_pipe_at_id_zero() -> None:
    attached: asyncio.Queue[tuple[zmux.Session, zmux.Pipe]] = asyncio.Queue()
    config = zmux.ListenerConfig(
        secure_server=zmux.SecureServer(Gate(), NODE),
        on_pipe_attached=lambda session, pipe: attached.put_nowait((session, pipe)),
    )
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(config=CONFIG, listener_config=config) as listener,
        AsyncExitStack() as sessions,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        pipe, _ = await zmux.establish(
            await zmux.dial_tcp(*addr), verifier=Trusting(), handle=HANDLE, psk=PSK
        )
        client = await sessions.enter_async_context(
            await zmux.Session.start(pipe, role=zmux.Role.CLIENT, config=CONFIG)
        )
        server = await sessions.enter_async_context(await listener.accept())
        bootstrap = client.pipe(0)
        assert bootstrap is not None and bootstrap.id == 0
        assert bootstrap.session is client
        stats = bootstrap.stats()
        assert stats is not None and stats.record_mode is zmux.RecordMode.SEALED
        # The listener announced the bootstrap pipe of the session it accepted.
        session, announced = await attached.get()
        assert (session.id, announced.id) == (server.id, 0)
        server_stats = announced.stats()
        assert server_stats is not None
        assert server_stats.record_mode is zmux.RecordMode.SEALED
        assert attached.empty()


@pytest.mark.parametrize("endpoint", ["serve_websocket", "serve_http"])
@pytest.mark.parametrize("mode", ["sealed", "trusted"])
async def test_a_websocket_join_takes_over_from_the_first_pipe(
    endpoint: str, mode: str
) -> None:
    config = zmux.Config(
        multipath=zmux.MultipathConfig(steady_attachments=4),
        security=zmux.SecurityConfig(allow_record_mode=lambda *_: True),
    )
    server = zmux.SecureServer(Gate(), NODE)
    async with zmux.Listener(
        config=config, listener_config=zmux.ListenerConfig(secure_server=server)
    ) as listener:
        if endpoint == "serve_http":
            addr = await listener.serve_http("127.0.0.1", 0, websocket=True)
        else:
            addr = await listener.serve_websocket("127.0.0.1", 0)
        url = f"ws://{addr[0]}:{addr[1]}/zmux"
        serving = asyncio.ensure_future(echo(listener))
        async with asyncio.timeout(20):
            pipe, _ = await zmux.establish(
                await zmux.dial_websocket(url),
                verifier=Trusting(),
                handle=HANDLE,
                psk=PSK,
            )
            async with await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=config
            ) as session:
                await round_trip(session)
                first = session.pipes()[0]
                extra = await session.add_pipe(
                    await zmux.dial_websocket(url),
                    options=zmux.PipeOptions(record_mode=mode),
                )
                await extra.wait_joined()
                assert session.stats().join_failures == 0
                # The joiner is ACTIVE once it wrote Confirm; the acceptor
                # attaches the pipe when Confirm arrives. Losing the first
                # pipe before that
                # loses the session.
                async with asyncio.timeout(5):
                    await extra.wait_attached()
                assert listener.stats().joins == 1
                first.abort()
                await round_trip(session, b"x" * 100_000)
        serving.cancel()
    assert listener.stats().joins == 1


async def test_a_server_credential_and_the_shaper() -> None:
    probe = Trusting()
    # Plans for the messages of the default (hybrid) Profiles.
    shaper = zmux.shaping.ShapingBundle.from_json(
        """{"tables":{"a":[[1,600,600]]},"kinds":{"default":[{"handshakes":
        {"establish":{"hello":{"pad_to":{"t":"a"},"delay":1000},
        "reply":{"pad_to":{"t":"a"}},"finish":{"pad_to":{"t":"a"}}}}}]}}"""
    )
    assert shaper.plan("default", "establish", "hello") == zmux.shaping.UnitPlan(
        pad_to=600, delay=0.001
    )

    # A budget without a handshake charge: the handshakes have no optional bytes.
    builtin = zmux.shaping.ShapingBudget.lightweight()
    unpadded = dataclasses.replace(
        builtin,
        defaults={k: v for k, v in builtin.defaults.items() if k != "handshake"},
    )

    gate = Gate()
    server = zmux.SecureServer(gate, NODE, shaper=shaper)
    async with zmux.Listener(
        config=CONFIG, listener_config=zmux.ListenerConfig(secure_server=server)
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            _, peer = await zmux.establish(
                await zmux.dial_tcp(*addr), verifier=probe, handle=HANDLE, psk=PSK
            )
            assert probe.seen is not None and probe.seen.credential is None
            gate.cred = (7, b"opaque")
            _, peer = await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=probe,
                handle=HANDLE,
                psk=PSK,
                shaper=shaper,
            )
            assert probe.seen.credential == (7, b"opaque")
            assert peer.credential == (7, b"opaque")
            assert peer.verdict is not None
            assert peer.verdict.principal == zmux.Principal(
                "static_key", peer.static_key
            )
            _, peer = await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=probe,
                handle=HANDLE,
                psk=PSK,
                shaper=shaper,
                config=CONFIG.replace(
                    shaping=dataclasses.replace(
                        CONFIG.shaping, bundle=shaper, budget=unpadded
                    )
                ),
            )
            assert peer.credential == (7, b"opaque")


@pytest.mark.parametrize("handshake_charge", [False, True])
async def test_establish_pays_under_the_budget_of_each_end(
    handshake_charge: bool,
) -> None:
    # The client pays under the budget of the session that attaches its
    # carrier, the bundle's for the direction it sends. The server pays under
    # the handshake budget it was given, apart from every session's; the
    # receipts of both transfer, by the name of their accounts, into the
    # accounts of the session the carrier joins.
    budget = direction_budget()
    if not handshake_charge:
        del budget["defaults"]["handshake"]
    plans = {m: {"pad_to": 1600} for m in ("hello", "reply", "finish")}
    bundle = zmux.shaping.ShapingBundle.from_json(
        json.dumps(
            {
                "session_budget": {"up": budget, "down": budget},
                "kinds": {"default": [{"handshakes": {"establish": plans}}]},
            }
        )
    )
    config = CONFIG.replace(shaping=dataclasses.replace(CONFIG.shaping, bundle=bundle))
    server = zmux.SecureServer(
        Gate(),
        NODE,
        shaper=bundle,
        shaping_budget=bundle.direction_budget(zmux.Role.SERVER),
    )
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            config=config, listener_config=zmux.ListenerConfig(secure_server=server)
        ) as listener,
    ):
        addr = await listener.serve_tcp("127.0.0.1", 0)
        pipe, _ = await zmux.establish(
            await zmux.dial_tcp(*addr),
            verifier=Trusting(),
            handle=HANDLE,
            psk=PSK,
            config=config,
        )
        async with (
            await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=config
            ) as client,
            await listener.accept() as accepted,
        ):
            for session in (client, accepted):
                paid = session.shaping.stats()["accounts"]["handshake"]
                assert (paid["consumed_bytes"] > 0) == handshake_charge, (
                    session is client,
                    paid,
                )


@pytest.mark.parametrize("select_config", [False, True])
@pytest.mark.parametrize("profile", [1, 4])
async def test_the_budget_draws_are_the_sessions_and_never_the_offers(
    select_config: bool, profile: int
) -> None:
    # Compare against a separate, identically seeded bundle to count the draws:
    # a client draws once for its Establish, which its session keeps, and a
    # server draws once for each session it starts. The parameter offer and
    # the handshake of the server draw nothing.
    budget = direction_budget(
        {
            "handshake": {
                "scope": "direction",
                "kind": "balance",
                "ceiling": 512,
                "initial": {"t": [[1, 100, 400]], "scope": "session"},
            }
        }
    )
    plans = {m: {"pad": 512} for m in ("hello", "reply", "finish")}
    definition = json.dumps(
        {
            "session_budget": {"up": budget, "down": budget},
            "kinds": {"default": [{"handshakes": {"establish": plans}}]},
        }
    )
    seed = b"\x03" * 32
    bundle = zmux.shaping.ShapingBundle.from_json(definition, seed=seed)
    expected = zmux.shaping.ShapingBundle.from_json(definition, seed=seed)
    up = zmux.Role.CLIENT
    down = zmux.Role.SERVER
    first_up, second_up = expected.direction_budget(up), expected.direction_budget(up)
    first_down, second_down = (
        expected.direction_budget(down),
        expected.direction_budget(down),
    )
    assert first_up is not None and second_up is not None and first_up != second_up
    assert (
        first_down is not None and second_down is not None and first_down != second_down
    )
    config = CONFIG.replace(shaping=dataclasses.replace(CONFIG.shaping, bundle=bundle))
    listener_config = zmux.ListenerConfig(
        secure_server=zmux.SecureServer(Gate(), NODE, accepted_profiles=[profile]),
        # Profile 4 sends no parameters before the client is committed: its
        # session is selected, not offered.
        offer_config=(lambda _: config) if select_config and profile == 1 else None,
        session_config=(lambda _: config) if select_config and profile == 4 else None,
    )
    handle, psk = (HANDLE, PSK) if profile == 1 else (b"", b"")
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            config=CONFIG if select_config else config, listener_config=listener_config
        ) as listener,
        AsyncExitStack() as stack,
    ):
        addr = await listener.serve_tcp("127.0.0.1", 0)
        pipes = []
        for _ in range(2):
            pipe, _ = await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=Trusting(),
                allowed_profiles=[profile],
                handle=handle,
                psk=psk,
                config=config,
            )
            pipes.append(pipe)
        with pytest.raises(ValueError, match="same config"):
            await zmux.Session.start(pipes[0], role=zmux.Role.CLIENT, config=CONFIG)
        # A client carrier keeps its own draw regardless of session start
        # order; a server session draws as it starts.
        server_budgets = []
        for pipe, drawn_up in ((pipes[1], second_up), (pipes[0], first_up)):
            client = await stack.enter_async_context(
                await zmux.Session.start(pipe, role=zmux.Role.CLIENT)
            )
            accepted = await stack.enter_async_context(await listener.accept())
            assert client.shaping.budget == drawn_up
            server_budgets.append(accepted.shaping.budget)
            balance = drawn_up.accounts["handshake"].kind
            assert isinstance(balance, zmux.shaping.ShapingBalance)
            paid = client.shaping.stats()["accounts"]["handshake"]
            # The plans exceed the sampled allowance, which the receipts exhaust.
            assert paid["consumed_bytes"] == balance.initial, paid
    # The order the server starts its sessions in is the Profile's.
    assert server_budgets in (
        [first_down, second_down],
        [second_down, first_down],
    )
    assert bundle.direction_budget(up) == expected.direction_budget(up)
    assert bundle.direction_budget(down) == expected.direction_budget(down)


@pytest.mark.parametrize("profile", [1, 3, 4, 5])
async def test_each_profile(profile: int) -> None:
    """X25519 with ML-KEM-768: each Profile, the ones without a pre-shared key only
    when listed."""
    with_psk = profile in (1, 3)
    handle, psk = (HANDLE, PSK) if with_psk else (b"", b"")
    gate = Gate()
    server = zmux.SecureServer(gate, NODE, accepted_profiles=[profile])
    rejected: asyncio.Queue[zmux.RejectInfo] = asyncio.Queue()

    def reject(failure: zmux.RejectInfo) -> zmux.RejectAction:
        rejected.put_nowait(failure)
        return zmux.RejectAction.CLOSE

    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            config=CONFIG,
            listener_config=zmux.ListenerConfig(secure_server=server, on_reject=reject),
        ) as listener,
        asyncio.TaskGroup() as tasks,
    ):
        addr = await listener.serve_tcp("127.0.0.1", 0)
        pipe, peer = await zmux.establish(
            await zmux.dial_tcp(*addr),
            verifier=Trusting(),
            allowed_profiles=[profile],
            handle=handle,
            psk=psk,
        )
        assert peer.profile == profile
        async with (
            await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=CONFIG
            ) as session,
            await listener.accept() as accepted,
        ):
            tasks.create_task(_serve(accepted))
            await round_trip(session, b"h" * 50_000)

        other = profile ^ 2 if with_psk else 9 - profile
        with pytest.raises(zmux.NoReplyError) as failure:
            await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=Trusting(),
                allowed_profiles=[other],
                reply_timeout=None,
                handle=handle,
                psk=psk,
            )
        assert isinstance(failure.value.__cause__, EOFError)
        info = rejected.get_nowait()
        assert (info.profile, info.reason) == (other, "profile_disabled")
        assert rejected.empty()


def test_a_bundle_chooses_a_candidate_and_plans() -> None:
    text = """{"tables":{"a":[[1,100,100]]},
      "session_budget":{"up":{"max_added_delay":2000,
        "accounts":{"cover":{"scope":"direction","kind":"balance","ceiling":500,"initial":500}},
        "charges":{"cover":[["cover"]]},"defaults":{"cover":"cover"}}},
      "kinds":{"default":[
      {"requires":["later"],"nonsense":1},
      {"handshakes":{"join":{"hello":{"pad_to":{"t":"a"},"delay":2000}}}}]}}"""
    b = zmux.shaping.ShapingBundle.from_json(text)
    assert b.selected("default") == 1
    assert b.plan("websocket", "join", "hello") == zmux.shaping.UnitPlan(
        pad_to=100, delay=0.002
    )
    assert b.plan("default", "join", "reply") is None
    budget = b.direction_budget(zmux.Role.CLIENT)
    assert budget is not None
    cover = budget.accounts["cover"].kind
    assert isinstance(cover, zmux.shaping.ShapingBalance) and cover.initial == 500
    zmux.Config(shaping=zmux.ShapingConfig(bundle=b))
    with pytest.raises(ValueError, match="no_candidate"):
        zmux.shaping.ShapingBundle.from_json(
            '{"kinds":{"default":[{"requires":["later"]}]}}'
        )
    with pytest.raises(ValueError, match="duplicate_key"):
        zmux.shaping.ShapingBundle.from_json('{"kinds":{"default":[]},"kinds":{}}')


async def test_a_refused_establish_goes_to_on_reject() -> None:
    asked: list[zmux.RejectInfo] = []

    def on_reject(info: zmux.RejectInfo) -> str:
        asked.append(info)
        return "close"

    server = zmux.SecureServer(Gate(psk=b"w" * 32), NODE)
    async with zmux.Listener(
        config=CONFIG,
        listener_config=zmux.ListenerConfig(secure_server=server, on_reject=on_reject),
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            with pytest.raises(zmux.ZmuxError):
                await zmux.establish(
                    await zmux.dial_tcp(*addr),
                    verifier=Trusting(),
                    handle=HANDLE,
                    psk=PSK,
                )
        # Counted once the carrier the joiner saw closed is dropped.
        await until(listener, lambda: listener.stats().rejected == 1)
        assert listener.stats().sessions == 0
    assert asked[0].reason == "auth"
    assert asked[0].record_mode is zmux.RecordMode.SEALED


async def test_an_unusable_resolution_is_a_gate_error_with_its_cause() -> None:
    asked: list[zmux.RejectInfo] = []

    def on_reject(info: zmux.RejectInfo) -> str:
        asked.append(info)
        return "close"

    server = zmux.SecureServer(Gate(psk=b"w" * 31), NODE)
    async with zmux.Listener(
        config=CONFIG,
        listener_config=zmux.ListenerConfig(secure_server=server, on_reject=on_reject),
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            with pytest.raises(zmux.ZmuxError):
                await zmux.establish(
                    await zmux.dial_tcp(*addr),
                    verifier=Trusting(),
                    handle=HANDLE,
                    psk=PSK,
                )
        await until(listener, lambda: listener.stats().rejected == 1)
    assert asked[0].reason == "gate_error"
    assert isinstance(asked[0].error, ValueError)
    assert "31 bytes" in str(asked[0].error)


async def test_record_policy_and_declare_end_to_end() -> None:
    seen: list[zmux.RecordPolicyInput] = []

    policy = zmux.RecordPolicy(default=zmux.RecordMode.TRUSTED)

    def allow(c: zmux.RecordPolicyInput, mode: zmux.RecordMode, peer: object) -> bool:
        seen.append(c)
        return mode is zmux.RecordMode.TRUSTED

    auth = zmux.PipeAuth(psk=b"k" * 32)
    config = zmux.Config(
        multipath=zmux.MultipathConfig(steady_attachments=4, pipe_auth=auth),
        security=zmux.SecurityConfig(record_policy=policy, allow_record_mode=allow),
    )
    server_config = zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=4, pipe_auth=dataclasses.replace(auth, end_to_end=True)
        ),
        security=zmux.SecurityConfig(allow_record_mode=allow),
    )
    async with zmux.Listener(config=server_config) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        server = asyncio.ensure_future(echo(listener))
        async with asyncio.timeout(10):
            async with await zmux.Session.start(
                await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT, config=config
            ) as session:
                assert session.info.weakest_record_mode is zmux.RecordMode.UNMANAGED
                session.security.declare_end_to_end()
                extra = await session.add_pipe(await zmux.dial_tcp(*addr))
                await extra.wait_joined()
                await round_trip(session)
        server.cancel()
    assert seen and not seen[0].is_first_pipe


async def test_a_secure_carrier_authorized_join_and_tracer() -> None:
    asked: list[int] = []

    class Trace(zmux.Tracer):
        def __init__(self) -> None:
            self.established_ = False
            self.sessions: set[int] = set()
            self.events: list[zmux.Event] = []

        def established(self, session_id: int) -> None:
            self.established_ = True
            self.sessions.add(session_id)

        def event(self, session_id: int, event: zmux.Event) -> None:
            self.sessions.add(session_id)
            self.events.append(event)

    # The secure carrier takes SEALED; TRUSTED, which the acceptor refuses,
    # would fail the join.
    policy = zmux.RecordPolicy(
        default=zmux.RecordMode.TRUSTED, secure=zmux.RecordMode.SEALED
    )

    async def authorize(facts: zmux.JoinAuthorization) -> bool:
        asked.append(facts.pipe_id)
        return True

    trace = Trace()
    auth = zmux.PipeAuth(psk=b"k" * 32)
    config = zmux.Config(
        multipath=zmux.MultipathConfig(steady_attachments=4, pipe_auth=auth),
        security=zmux.SecurityConfig(record_policy=policy),
        hooks=zmux.Hooks(tracer=trace),
    )
    server_config = zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=4,
            authorize_join=authorize,
            pipe_auth=dataclasses.replace(auth, end_to_end=True),
        )
    )
    async with zmux.Listener(config=server_config) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        server = asyncio.ensure_future(echo(listener))
        async with asyncio.timeout(10):
            async with await zmux.Session.start(
                await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT, config=config
            ) as session:
                session.security.declare_end_to_end()
                reader, writer = await asyncio.open_connection(*addr)
                carrier = zmux.pipe_from_streams(reader, writer, max_record=16384)
                carrier.declare_carrier_secure()
                extra = await session.add_pipe(carrier)
                await extra.wait_joined()
                await round_trip(session)
                assert session.info.multipath is zmux.Multipath.IN_USE
                session_id = session.id
        server.cancel()
    assert asked == [extra.id]
    assert trace.established_
    assert trace.sessions == {session_id}
    assert any(
        isinstance(e, zmux.PipeJoined) and e.pipe == extra.id for e in trace.events
    )


def test_removed_names_are_gone() -> None:
    assert not hasattr(zmux.PipeAuth, "insecure")
    assert not hasattr(zmux, "PipeReservation")
    assert not hasattr(zmux.Session, "reserve_pipe")
    assert not hasattr(zmux.Session, "join_secret_pending")
    with pytest.raises(TypeError):
        zmux.Listener(answer_unknown_joins=True)  # type: ignore[call-arg]


def test_a_secure_server_is_checked_when_made() -> None:
    zmux.SecureServer(Gate(), NODE, accepted_profiles=[4, 5])
    with pytest.raises(ValueError, match="unknown or reserved"):
        zmux.SecureServer(Gate(), NODE, accepted_profiles=[1, 6])
    with pytest.raises(ValueError):
        zmux.SecureServer(Gate(), zmux.StaticKey.from_scalar(bytes(32)))


async def test_a_profile_without_a_key_is_accepted_only_when_listed() -> None:
    rejected: list[zmux.RejectInfo] = []

    def reject(info: zmux.RejectInfo) -> zmux.RejectAction:
        rejected.append(info)
        return zmux.RejectAction.CLOSE

    for listed in (False, True):
        profiles = [4, 5] if listed else None
        server = zmux.SecureServer(Gate(), NODE, accepted_profiles=profiles)
        async with (
            asyncio.timeout(WATCHDOG),
            zmux.Listener(
                config=CONFIG,
                listener_config=zmux.ListenerConfig(
                    secure_server=server, on_reject=reject
                ),
            ) as listener,
        ):
            addr = await listener.serve_tcp("127.0.0.1", 0)
            go = zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=Trusting(),
                allowed_profiles=[4],
                reply_timeout=None,
            )
            if listed:
                pipe, peer = await go
                assert peer.profile == 4
                async with (
                    await zmux.Session.start(
                        pipe, role=zmux.Role.CLIENT, config=CONFIG
                    ) as client,
                    await listener.accept(),
                ):
                    assert client.info.is_established
            else:
                with pytest.raises(zmux.NoReplyError) as failure:
                    await go
                assert isinstance(failure.value.__cause__, EOFError)
    assert [(info.profile, info.reason) for info in rejected] == [
        (4, "profile_disabled")
    ]


async def test_configuration_errors_and_names() -> None:
    with pytest.raises(ValueError, match="resume_timeout"):
        zmux.Config(multipath=zmux.MultipathConfig(resume_timeout=0))
    assert not hasattr(zmux.PipeAuth, "secure_carrier")
    assert issubclass(zmux.ResumeFailedError, zmux.SessionClosedError)
    assert issubclass(zmux.JoinPendingError, zmux.PipeError)
    assert issubclass(zmux.PipeGoneError, zmux.PipeError)
    assert zmux.EventKind.RESUME_UNATTENDED.value == "ResumeUnattended"
    async with zmux.Listener() as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            for bad in (
                zmux.Config(multipath=zmux.MultipathConfig(steady_attachments=2)),
                zmux.Config(
                    multipath=zmux.MultipathConfig(
                        steady_attachments=2, pipe_auth=zmux.PipeAuth(end_to_end=True)
                    )
                ),
            ):
                with pytest.raises(ValueError):
                    await zmux.Session.start(
                        await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT, config=bad
                    )
    # A configuration the core cannot use is refused when it is made.
    with pytest.raises(zmux.InvalidArgumentError):
        zmux.Config(timeouts=zmux.Timeouts(join_timeout=0))
    with pytest.raises(zmux.InvalidArgumentError):
        zmux.Config(
            multipath=zmux.MultipathConfig(steady_attachments=4),
            security=zmux.SecurityConfig(
                session_crypto=zmux.SessionCrypto(suites=(1,), groups=(1,))
            ),
        )


def test_join_psk_derivation() -> None:
    mine = zmux.SessionCrypto(suites=(1,), groups=(zmux.KeyGroup.X25519_MLKEM768,))
    crypto = zmux.adapter.session_crypto(mine, mine)
    secret = b"e" * 32
    i = zmux.adapter.derive_join_psk(
        1, secret, role=zmux.Role.CLIENT, session_crypto=crypto
    )
    r = zmux.adapter.derive_join_psk(
        1, secret, role=zmux.Role.SERVER, session_crypto=crypto
    )
    assert len(i) == 32 and i != r
    assert i == zmux.adapter.expand_join_psk(
        1, secret, role=zmux.Role.CLIENT, session_crypto=crypto, length=32
    )
    with pytest.raises(ValueError):
        zmux.adapter.derive_join_psk(
            1 << 40, secret, role=zmux.Role.CLIENT, session_crypto=crypto
        )
    with pytest.raises(ValueError):
        zmux.adapter.session_crypto(zmux.SessionCrypto(suites=(), groups=(2,)), mine)


class Judge:
    """A host's verifier, synchronous: passes with a value, or raises what it is told."""

    def __init__(
        self, raises: type[Exception] | None = None, proof_key: bytes | None = None
    ):
        self.raises = raises
        self.proof_key = proof_key
        self.inputs: list[zmux.VerifyInput] = []

    def verify(self, request: zmux.VerifyInput) -> zmux.VerifyVerdict:
        self.inputs.append(request)
        if self.raises is not None:
            raise self.raises("no")
        return zmux.VerifyVerdict(
            zmux.Principal("other", b"who", code=9),
            proof_key=self.proof_key,
            value={"name": "host's"},
        )


async def test_application_data_and_the_verdict() -> None:
    """Each side supplies its data by a callable, sync or async; the peer's data comes
    with its message and protection, authenticated only once the peer passed."""
    asked: list[tuple[int, zmux.VerifyInput | None]] = []
    verdicts: list[zmux.VerifyVerdict | None] = []

    def client_data(
        message: int,
        verified_peer: zmux.VerifyInput | None,
        verdict: zmux.VerifyVerdict | None,
    ) -> bytes | None:
        asked.append((message, verified_peer))
        verdicts.append(verdict)
        return b"m1" if message == 1 else b"m3"

    async def server_data(
        message: int,
        verified_peer: zmux.VerifyInput | None,
        verdict: zmux.VerifyVerdict | None,
    ) -> bytes | None:
        assert message == 2 and verified_peer is not None and verdict is None
        assert [a.data for a in verified_peer.peer_app_data] == [b"m1"]
        assert verified_peer.peer_static == b""
        return b"m2"

    judge = Judge()
    gate = Gate()
    server = zmux.SecureServer(
        gate,
        NODE,
        client_verifier=judge,
        app_data=server_data,
        local_context=b"listener",
    )
    async with zmux.Listener(
        config=CONFIG, listener_config=zmux.ListenerConfig(secure_server=server)
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        verifier = Judge()
        async with asyncio.timeout(10):
            _, peer = await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=verifier,
                handle=HANDLE,
                psk=PSK,
                app_data=client_data,
                local_context=b"dial",
                credential=(5, b"me"),
            )
            await until(gate.notifications, lambda: gate.committed)
    assert peer.app_data == (zmux.AppData(2, b"m2", True, True),)
    assert peer.verdict is not None and peer.verdict.value == {"name": "host's"}
    assert peer.verdict.principal == zmux.Principal("other", b"who", 9)
    seen = verifier.inputs[0]
    assert seen.local_context == b"dial"
    assert seen.peer_app_data == (zmux.AppData(2, b"m2", True, False),)
    assert [m for m, _ in asked] == [1, 3]
    # Message 3 sees the client's verdict on the server, value included.
    assert verdicts[0] is None
    assert verdicts[1] is not None and verdicts[1].value == {"name": "host's"}
    assert verdicts[1].principal == zmux.Principal("other", b"who", 9)
    assert asked[1][1] is not None and asked[1][1].peer_app_data == seen.peer_app_data
    client = judge.inputs[0]
    assert client.role is zmux.Role.CLIENT
    assert client.credential == (5, b"me")
    assert client.local_context == b"listener"
    assert all(not a.authenticated for a in client.peer_app_data)
    committed = gate.committed[0]
    assert committed.app_data == (
        zmux.AppData(1, b"m1", False, False),
        zmux.AppData(3, b"m3", True, True),
    )
    assert committed.verdict is not None and committed.verdict.value == {
        "name": "host's"
    }


async def test_too_much_application_data_fails_and_none_is_unbounded() -> None:
    def big(
        message: int,
        verified_peer: zmux.VerifyInput | None,
        verdict: zmux.VerifyVerdict | None,
    ) -> bytes | None:
        return b"x" * 300 if message == 2 else None

    server = zmux.SecureServer(Gate(), NODE, app_data=big)
    async with zmux.Listener(
        config=CONFIG, listener_config=zmux.ListenerConfig(secure_server=server)
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            with pytest.raises(zmux.SecureCarrierError) as received:
                await zmux.establish(
                    await zmux.dial_tcp(*addr), verifier=Judge(), handle=HANDLE, psk=PSK
                )
            assert received.value.kind == "too_large"
            _, peer = await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=Judge(),
                handle=HANDLE,
                psk=PSK,
                max_app_data=None,
            )
            assert peer.app_data[0].data == b"x" * 300


async def test_a_handshake_message_above_8192_bytes_is_refused_locally() -> None:
    # The client's message 3 would exceed the 8192-byte handshake message
    # floor: nothing is written and the caller's value is at fault.
    server = zmux.SecureServer(Gate(), NODE, client_verifier=Judge())
    async with zmux.Listener(
        config=CONFIG, listener_config=zmux.ListenerConfig(secure_server=server)
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            with pytest.raises(zmux.InvalidArgumentError) as e:
                await zmux.establish(
                    await zmux.dial_tcp(*addr),
                    verifier=Judge(),
                    handle=HANDLE,
                    psk=PSK,
                    credential=(5, b"c" * 9000),
                )
            assert e.value.kind is zmux.ErrorKind.TOO_LARGE


async def test_transcript_proofs_and_pq_authentication() -> None:
    """Both ends sign with ML-DSA-44 keys their verdicts name: both are PQ
    authenticated; a pin can name the proof key too."""
    server_key = zmux.SigningKey.generate()
    client_key = zmux.SigningKey.generate(zmux.KeyAlg.MLDSA44)
    assert server_key.proof_key == (zmux.KeyAlg.MLDSA44, server_key.public)
    assert server_key.key_id == zmux.key_id(zmux.KeyAlg.MLDSA44, server_key.public)

    class HostSigner:
        """A host's signer, `async`, here of a key of this process."""

        proof_key = client_key.proof_key

        async def sign(self, message: bytes) -> bytes:
            return client_key.sign(message)

    gate = Gate()
    server = zmux.SecureServer(
        gate,
        NODE,
        signer=server_key,
        client_verifier=Judge(proof_key=client_key.key_id),
        require_pq_auth=True,
    )
    async with zmux.Listener(
        config=CONFIG, listener_config=zmux.ListenerConfig(secure_server=server)
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        node_id = zmux.static_key_id((await establish_once(*addr)).static_key)
        async with asyncio.timeout(10):
            _, peer = await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=zmux.PinVerifier(node_id, proof_key=server_key.key_id),
                handle=HANDLE,
                psk=PSK,
                signer=HostSigner(),
                require_pq_auth=True,
            )
            assert peer.pq_authenticated and peer.pq_confidential
            await until(gate.notifications, lambda: gate.committed)
            assert gate.committed[-1].pq_authenticated
            # A verdict naming another proof key fails the server.
            with pytest.raises(zmux.ZmuxError):
                await zmux.establish(
                    await zmux.dial_tcp(*addr),
                    verifier=Judge(proof_key=bytes(32)),
                    handle=HANDLE,
                    psk=PSK,
                    signer=client_key,
                )
    with pytest.raises(ValueError):
        zmux.SecureServer(Gate(), NODE, require_pq_auth=True)
    with pytest.raises(ValueError):
        zmux.SecureServer(
            Gate(),
            NODE,
            require_pq_auth=True,
            client_verifier=zmux.PinVerifier(bytes(32)),
        )


async def establish_once(host: str, port: int) -> zmux.Peer:
    """The server's static key, as an unpinned client learns it."""
    async with asyncio.timeout(10):
        _, peer = await zmux.establish(
            await zmux.dial_tcp(host, port), verifier=Judge(), handle=HANDLE, psk=PSK
        )
    return peer


@pytest.mark.parametrize(
    ("raises", "rejected"),
    [
        (zmux.VerifyRejectedError, True),
        (ValueError, True),
        (zmux.VerifyUnavailableError, False),
    ],
)
async def test_a_rejection_and_a_temporary_failure(
    raises: type[Exception], rejected: bool
) -> None:
    """Only a rejection goes to the reject policy; any exception but
    `VerifyUnavailable` is one."""
    refusals: list[zmux.RejectInfo] = []
    refused = CallbackSignal()

    def on_reject(info: zmux.RejectInfo) -> str:
        refusals.append(info)
        refused.notify()
        return "close"

    gate = Gate()
    server = zmux.SecureServer(gate, NODE, client_verifier=Judge(raises))
    async with zmux.Listener(
        config=CONFIG,
        listener_config=zmux.ListenerConfig(secure_server=server, on_reject=on_reject),
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            pipe, _ = await zmux.establish(
                await zmux.dial_tcp(*addr), verifier=Judge(), handle=HANDLE, psk=PSK
            )
            with pytest.raises(zmux.ZmuxError):
                async with await zmux.Session.start(
                    pipe, role=zmux.Role.CLIENT, config=CONFIG
                ) as session:
                    await round_trip(session)
            if rejected:
                await until(refused, lambda: refusals)
            else:
                await until(listener, lambda: listener.stats().setup_failures == 1)
                assert listener.stats().rejected == 0
    if rejected:
        (refusal,) = refusals
        assert refusal.reason == "credentials_failed"
        assert isinstance(refusal.error, zmux.CredentialsFailedError)
        assert refusal.error.kind == "credentials_failed"
        assert refusal.error.reason == "verifier"
        assert isinstance(refusal.error.__cause__, zmux.VerifyRejectedError)
        assert f"{raises.__name__}: no" in str(refusal.error.__cause__)
    else:
        assert refusals == []
    assert not gate.committed


async def test_an_epoch_advance_is_reported() -> None:
    config = zmux.Config(
        multipath=zmux.MultipathConfig(steady_attachments=4),
        security=zmux.SecurityConfig(epoch_policy=zmux.EpochPolicy.MANUAL),
    )
    async with zmux.Listener(
        config=config,
        listener_config=zmux.ListenerConfig(
            secure_server=zmux.SecureServer(Gate(), NODE)
        ),
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        server = asyncio.ensure_future(echo(listener))
        async with asyncio.timeout(10):
            pipe, _ = await zmux.establish(
                await zmux.dial_tcp(*addr), verifier=Judge(), handle=HANDLE, psk=PSK
            )
            async with await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=config
            ) as session:
                await round_trip(session)
                extra = await session.add_pipe(
                    await zmux.dial_tcp(*addr),
                    options=zmux.PipeOptions(record_mode="sealed"),
                )
                await extra.wait_joined()
                assert {p.epoch for p in session.observation.pipe_stats()} == {0}
                assert session.security.epoch == 0
                session.security.advance_epoch()
                while True:
                    event = await session.next_event()
                    assert not isinstance(event, zmux.EpochDeleted)
                    if isinstance(event, zmux.EpochCommitted):
                        assert event.epoch == 1
                        break
                # The offerer switches as the answer arrives.
                await until(session, lambda: session.security.epoch == 1)
                await round_trip(session)
        server.cancel()
    # Zero is a configuration error; a negative value is no duration or count.
    for bad in ({"period": 0}, {"joins": 0}):
        with pytest.raises(ValueError):
            zmux.EpochPolicy(**bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        zmux.Config(
            security=zmux.SecurityConfig(epoch_policy=zmux.EpochPolicy(joins=-1))
        )


# HS-21
def test_secure_carrier_errors() -> None:
    assert issubclass(zmux.SecureCarrierError, zmux.ZmuxError)
    assert issubclass(zmux.CredentialsFailedError, zmux.SecureCarrierError)
    assert zmux.CredentialsFailedError.kind == "credentials_failed"
    assert zmux.SecureCarrierError().code is None
    # A duplicate that cannot be decided is an argument error the caller mends.
    assert issubclass(zmux.DuplicateUndecidedError, zmux.ZmuxError)
    assert issubclass(zmux.DuplicateUndecidedError, ValueError)


def test_static_key() -> None:
    public = NODE.public_key
    other = zmux.StaticKey.from_scalar(bytes(31) + b"\x01")
    assert len(public) == 32 and public != other.public_key
    assert NODE.scalar == hashlib.sha256(b"node").digest()
    assert zmux.static_key_id(public) == zmux.key_id(zmux.KeyAlg.X25519, public)
    assert repr(NODE) == "StaticKey(..)"
    for bad in (b"short", bytes(33)):
        with pytest.raises(ValueError):
            zmux.StaticKey.from_scalar(bad)
    generated = zmux.StaticKey.generate()
    assert generated.public_key != generated.__class__.generate().public_key
    assert not hasattr(zmux, "static_public")


async def test_a_single_pipe_session_has_no_epoch() -> None:
    async with zmux.Listener() as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            async with await zmux.Session.start(
                await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT
            ) as session:
                assert session.security.epoch is None


@pytest.mark.parametrize(
    ("server_args", "reason"),
    [
        # The verdict names a proof key and the client proves nothing.
        ("proof", "proof"),
        # The verifier passes the client without a proof, and the server
        # requires the post-quantum authentication a proof gives.
        ("pq", "pq_auth_required"),
    ],
)
async def test_the_server_names_a_credential_refusal_by_its_own_reason(
    server_args: str, reason: str
) -> None:
    """A server judging a client closes that carrier and reports the reason to
    `on_reject` and its statistics; it raises nothing to the application, and
    the client learns nothing from the wire."""
    refusals: list[zmux.RejectInfo] = []
    refused = CallbackSignal()

    def on_reject(info: zmux.RejectInfo) -> str:
        refusals.append(info)
        refused.notify()
        return "close"

    client_key = zmux.SigningKey.generate(zmux.KeyAlg.MLDSA44)
    if server_args == "proof":
        server = zmux.SecureServer(
            Gate(), NODE, client_verifier=Judge(proof_key=client_key.key_id)
        )
    else:
        server = zmux.SecureServer(
            Gate(),
            NODE,
            client_verifier=Judge(),
            signer=zmux.SigningKey.generate(),
            require_pq_auth=True,
        )
    async with zmux.Listener(
        config=CONFIG,
        listener_config=zmux.ListenerConfig(secure_server=server, on_reject=on_reject),
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        async with asyncio.timeout(10):
            pipe, _ = await zmux.establish(
                await zmux.dial_tcp(*addr),
                verifier=Judge(),
                handle=HANDLE,
                psk=PSK,
            )
            with pytest.raises(zmux.ZmuxError):
                async with await zmux.Session.start(
                    pipe, role=zmux.Role.CLIENT, config=CONFIG
                ) as session:
                    await round_trip(session)
            await until(refused, lambda: refusals)
        (refusal,) = refusals
        assert refusal.reason == reason
        assert isinstance(refusal.error, zmux.CredentialsFailedError)
        assert refusal.error.kind == "credentials_failed"
        assert refusal.error.reason == reason
        if reason == "proof":
            assert isinstance(refusal.error.__cause__, zmux.CredentialsFailedError)
            assert refusal.error.__cause__.kind == "credentials_failed"
        else:
            assert refusal.error.__cause__ is None
        await until(listener, lambda: listener.stats().rejected == 1)
        # Nothing reached the application: no session was accepted.
        assert listener.stats().sessions == 0


async def test_credentials_failed_is_raised_by_the_side_that_judged() -> None:
    """A client whose verifier rejects the server or cannot decide, or whose
    `require_pq_auth` does not hold, fails with `CredentialsFailedError`."""
    server = zmux.SecureServer(Gate(), NODE)
    async with zmux.Listener(
        config=CONFIG, listener_config=zmux.ListenerConfig(secure_server=server)
    ) as listener:
        addr = await listener.serve_tcp("127.0.0.1", 0)
        for verifier, pq, reason, cause in (
            (
                Judge(zmux.VerifyRejectedError),
                False,
                "verifier",
                zmux.VerifyRejectedError,
            ),
            (
                Judge(zmux.VerifyUnavailableError),
                False,
                "verifier",
                zmux.VerifyUnavailableError,
            ),
            (Judge(proof_key=bytes(32)), False, "proof", zmux.CredentialsFailedError),
            (Judge(), True, "pq_auth_required", zmux.CredentialsFailedError),
        ):
            async with asyncio.timeout(10):
                with pytest.raises(zmux.CredentialsFailedError) as e:
                    await zmux.establish(
                        await zmux.dial_tcp(*addr),
                        verifier=verifier,
                        handle=HANDLE,
                        psk=PSK,
                        require_pq_auth=pq,
                    )
            assert e.value.kind == "credentials_failed" and e.value.code is None
            assert e.value.reason == reason
            assert isinstance(e.value.__cause__, cause)


@pytest.mark.parametrize(
    ("callback", "message"),
    [("verifier", 2), ("app_data", 1), ("app_data", 3)],
)
async def test_establish_preserves_host_error(callback: str, message: int) -> None:
    failure = zmux.VerifyUnavailableError("host unavailable")

    class Verifier:
        def verify(self, _input: zmux.VerifyInput) -> zmux.VerifyVerdict:
            raise failure

    async def app_data(
        current: int,
        _peer: zmux.VerifyInput | None,
        _verdict: zmux.VerifyVerdict | None,
    ) -> None:
        if current == message:
            raise failure

    server = zmux.SecureServer(Gate(), NODE)
    async with (
        asyncio.timeout(5),
        zmux.Listener(
            listener_config=zmux.ListenerConfig(secure_server=server)
        ) as listener,
    ):
        addr = await listener.serve_tcp("127.0.0.1", 0)
        if callback == "verifier":
            with pytest.raises(zmux.CredentialsFailedError) as credential:
                await zmux.establish(
                    await zmux.dial_tcp(*addr),
                    verifier=Verifier(),
                    handle=HANDLE,
                    psk=PSK,
                )
            assert credential.value.reason == "verifier"
            assert credential.value.__cause__ is failure
        else:
            with pytest.raises(zmux.VerifyUnavailableError) as app:
                await zmux.establish(
                    await zmux.dial_tcp(*addr),
                    verifier=Judge(),
                    handle=HANDLE,
                    psk=PSK,
                    app_data=app_data,
                )
            assert app.value is failure


@pytest.mark.parametrize("reply_error", [EOFError, TimeoutError])
async def test_no_reply_preserves_io_type(reply_error: type[Exception]) -> None:
    client, peer = zmux.adapter.pipe_pair()

    async def end_after_hello() -> None:
        assert await peer.read()
        await peer.write(b"")

    async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
        if reply_error is EOFError:
            tasks.create_task(end_after_hello())
        with pytest.raises(zmux.NoReplyError) as refused:
            await zmux.establish(
                client,
                verifier=Judge(),
                handle=HANDLE,
                psk=PSK,
                reply_timeout=None if reply_error is EOFError else 0,
            )
        assert isinstance(refused.value.__cause__, reply_error)


async def test_the_offer_hook_sees_the_psk_identity_before_the_client_writes() -> None:
    """The listener offers the session's parameters from the Establish's PSK
    identity once message 1 authenticated (Profile 1): the hook has run and
    the server's parameters are on their way before the client's first write,
    and they carry its choice. The session hook runs once the gate committed
    the client, and sees what the gate returned."""
    layers: asyncio.Queue[zmux.SecureLayer | None] = asyncio.Queue()
    requests: asyncio.Queue[zmux.SessionRequest] = asyncio.Queue()

    def offer(request: zmux.OfferRequest) -> zmux.Config:
        layers.put_nowait(request.layer)
        assert request.carrier.admitted is None
        return CONFIG.replace(
            runtime=dataclasses.replace(CONFIG.runtime, protocols=("by-handle",))
        )

    def configure(request: zmux.SessionRequest) -> None:
        requests.put_nowait(request)

    server = zmux.SecureServer(Gate(), NODE, accepted_profiles=[1])
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            config=CONFIG,
            listener_config=zmux.ListenerConfig(
                secure_server=server, offer_config=offer, session_config=configure
            ),
        ) as listener,
    ):
        addr = await listener.serve_tcp("127.0.0.1", 0)
        pipe, _ = await zmux.establish(
            await zmux.dial_tcp(*addr),
            verifier=Trusting(),
            allowed_profiles=[1],
            handle=HANDLE,
            psk=PSK,
        )
        # Nothing of the client's session is written yet.
        layer = await layers.get()
        assert layer is not None
        assert layer.handle == HANDLE
        assert layer.profile == 1
        assert layer.server_key_id == zmux.static_key_id(NODE.public_key)
        client_config = CONFIG.replace(
            runtime=dataclasses.replace(
                CONFIG.runtime, protocols=("anonymous", "by-handle")
            )
        )
        async with (
            await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=client_config
            ) as session,
            await listener.accept() as accepted,
        ):
            assert session.info.protocol == accepted.info.protocol == "by-handle"
        request = await requests.get()
        assert request.offered is not None
        assert request.offered.runtime.protocols == ("by-handle",)
        assert request.carrier.admitted == "client 1"
        assert request.carrier.entry is None
        assert layers.empty() and requests.empty()


async def test_a_profile_without_a_handle_selects_its_session_unoffered() -> None:
    """Profile 4 sends no parameters before the gate committed the client: the
    offer hook is not asked, and the session hook selects the configuration
    the parameters then carry."""
    offers: list[zmux.OfferRequest] = []
    requests: asyncio.Queue[zmux.SessionRequest] = asyncio.Queue()

    def offer(request: zmux.OfferRequest) -> None:
        offers.append(request)

    def configure(request: zmux.SessionRequest) -> zmux.Config:
        requests.put_nowait(request)
        return CONFIG.replace(
            runtime=dataclasses.replace(CONFIG.runtime, protocols=("anonymous",))
        )

    server = zmux.SecureServer(Gate(), NODE, accepted_profiles=[4])
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            config=CONFIG,
            listener_config=zmux.ListenerConfig(
                secure_server=server, offer_config=offer, session_config=configure
            ),
        ) as listener,
    ):
        addr = await listener.serve_tcp("127.0.0.1", 0)
        pipe, _ = await zmux.establish(
            await zmux.dial_tcp(*addr),
            verifier=Trusting(),
            allowed_profiles=[4],
        )
        client_config = CONFIG.replace(
            runtime=dataclasses.replace(
                CONFIG.runtime, protocols=("anonymous", "by-handle")
            )
        )
        async with (
            await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=client_config
            ) as session,
            await listener.accept() as accepted,
        ):
            assert session.info.protocol == accepted.info.protocol == "anonymous"
        request = await requests.get()
        assert request.offered is None
        assert request.carrier.admitted == "client 1"
    assert offers == []


async def test_gate_application_refusal_reaches_reject_hook() -> None:
    class Refusing(Gate):
        def commit(self, handle: bytes, peer: zmux.Peer, source: object) -> str:
            raise zmux.RefusalError(42, reason="at capacity")

    rejected: asyncio.Queue[zmux.RejectInfo] = asyncio.Queue()

    def on_reject(info: zmux.RejectInfo) -> zmux.RejectAction:
        rejected.put_nowait(info)
        return zmux.RejectAction.CLOSE

    server = zmux.SecureServer(Refusing(), NODE)
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            config=CONFIG,
            listener_config=zmux.ListenerConfig(
                secure_server=server, on_reject=on_reject
            ),
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        pipe, _ = await zmux.establish(
            await zmux.dial_tcp(*addr), verifier=Trusting(), handle=HANDLE, psk=PSK
        )
        del pipe
        info = await rejected.get()
        assert info.reason == "commit"
        assert isinstance(info.error, zmux.RefusalError)
        assert (info.error.code, info.error.reason) == (42, "at capacity")


async def test_only_a_failed_resolve_carries_the_gate_failure() -> None:
    class Failing(Gate):
        def __init__(self, where: str) -> None:
            super().__init__()
            self.where = where

        def resolve(self, handle: bytes, source: object) -> zmux.Resolution:
            if self.where == "resolve":
                raise zmux.VerifyUnavailableError("store offline")
            return super().resolve(handle, source)

        def commit(self, handle: bytes, peer: zmux.Peer, source: object) -> str:
            raise zmux.VerifyRejectedError("not this one")

    for where, reason in (("resolve", "gate_error"), ("commit", "commit")):
        rejected: asyncio.Queue[zmux.RejectInfo] = asyncio.Queue()

        def on_reject(info: zmux.RejectInfo) -> zmux.RejectAction:
            rejected.put_nowait(info)  # noqa: B023
            return zmux.RejectAction.CLOSE

        server = zmux.SecureServer(Failing(where), NODE)
        async with (
            asyncio.timeout(WATCHDOG),
            zmux.Listener(
                config=CONFIG,
                listener_config=zmux.ListenerConfig(
                    secure_server=server, on_reject=on_reject
                ),
            ) as listener,
        ):
            addr = await listener.serve_tcp(LOOPBACK, 0)
            with suppress(zmux.ZmuxError):
                await zmux.establish(
                    await zmux.dial_tcp(*addr),
                    verifier=Trusting(),
                    handle=HANDLE,
                    psk=PSK,
                )
            info = await rejected.get()
        assert info.reason == reason
        if where == "resolve":
            assert isinstance(info.error, zmux.VerifyUnavailableError)
        else:
            assert info.error is None
