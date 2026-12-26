"""The setup hooks of a listener: `offer_config`, `session_config`,
`on_abandon`, the gate's failures and the setup bounds.

Every wait is on an event the hook or the listener publishes, under a hard
timeout; nothing depends on how fast the machine is.
"""

from __future__ import annotations

import asyncio
import hashlib
import sys
from collections.abc import Awaitable
from typing import cast

import pytest
import zmux
from scripted_peer import ScriptedPeer, transport_parameters
from support import LOOPBACK, WATCHDOG, Tls, until

NODE = zmux.StaticKey.from_scalar(hashlib.sha256(b"node").digest())
HANDLE, PSK = zmux.adapter.derive_handle_psk(b"s" * 32, b"setup-tests")
PAD = '{"machines":[{"start":0,"states":[{"record":{"pad_to":1000}}]}]}'
OFFERED = zmux.Config(runtime=zmux.RuntimeConfig(protocols=("offered",)))
PROTOCOLS = zmux.Config(runtime=zmux.RuntimeConfig(protocols=("offered", "other")))


def reports(monkeypatch: pytest.MonkeyPatch) -> list[BaseException | None]:
    """The exceptions the process reports as unraisable from now on."""
    seen: list[BaseException | None] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda e: seen.append(e.exc_value))
    return seen


def listener_with(**hooks: object) -> zmux.Listener:
    return zmux.Listener(listener_config=zmux.ListenerConfig(**hooks))  # type: ignore[arg-type]


async def dial(
    addr: tuple[str, int], config: zmux.Config | None = None
) -> zmux.Session:
    return await zmux.Session.start(
        await zmux.dial_tcp(*addr), role=zmux.Role.CLIENT, config=config
    )


async def close_of(connect: Awaitable[zmux.Session]) -> zmux.SessionClosedError:
    """How a session the listener refuses ends: the close that follows its
    parameters may arrive before `connect` returns, or after."""
    try:
        session = await connect
    except zmux.SessionClosedError as e:
        return e
    closed = await session.wait_closed()
    assert isinstance(closed, zmux.SessionClosedError)
    return closed


# ---- the identity and the requests ----------------------------------------------


async def test_the_hooks_see_one_identity_with_the_carriers_metadata(tls: Tls) -> None:
    server_tls, client_tls = tls
    offers: list[zmux.OfferRequest] = []
    sessions: list[zmux.SessionRequest] = []

    def offer(request: zmux.OfferRequest) -> zmux.Config:
        offers.append(request)
        return OFFERED

    def select(request: zmux.SessionRequest) -> None:
        sessions.append(request)

    def decide(info: zmux.CarrierInfo, prefix: bytes) -> zmux.AdmissionVerdict:
        return zmux.AdmissionVerdict.accept(value="entry")

    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            offer_config=offer,
            session_config=select,
            admission=zmux.Admission(decide),
        ) as listener,
    ):
        addr = await listener.serve_tls(LOOPBACK, 0, tls=server_tls)
        pipe = await zmux.dial_tls(*addr, tls=client_tls, server_name="localhost")
        async with (
            await zmux.Session.start(pipe, role=zmux.Role.CLIENT, config=PROTOCOLS),
            await listener.accept(),
        ):
            pass
    (offered,), (selected,) = offers, sessions
    assert offered.layer is None
    for carrier in (offered.carrier, selected.carrier):
        assert isinstance(carrier, zmux.CarrierIdentity)
        assert carrier.info.server_name == "localhost"
        assert carrier.info.alpn is not None
        assert carrier.info.source is not None and carrier.info.peer is not None
        assert carrier.entry == "entry"
    assert offered.carrier.info.source == selected.carrier.info.source
    assert offered.carrier.info.alpn == selected.carrier.info.alpn
    assert selected.offered == OFFERED
    assert selected.carrier.admitted == "entry"


async def test_the_offer_selects_the_parameters_and_the_session_keeps_them() -> None:
    sessions: list[zmux.SessionRequest] = []

    def select(request: zmux.SessionRequest) -> None:
        sessions.append(request)

    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            offer_config=lambda _: OFFERED, session_config=select
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        async with (
            await dial(addr, PROTOCOLS) as client,
            await listener.accept() as peer,
        ):
            assert client.info.protocol == peer.info.protocol == "offered"
    (request,) = sessions
    assert request.offered == OFFERED


async def test_a_listener_without_an_offer_offers_its_own_configuration() -> None:
    sessions: list[zmux.SessionRequest] = []
    listener = zmux.Listener(
        config=OFFERED,
        listener_config=zmux.ListenerConfig(session_config=sessions.append),
    )
    async with asyncio.timeout(WATCHDOG), listener:
        addr = await listener.serve_tcp(LOOPBACK, 0)
        async with await dial(addr, PROTOCOLS) as client, await listener.accept():
            assert client.info.protocol == "offered"
    (request,) = sessions
    assert request.offered == OFFERED


@pytest.mark.parametrize("by_hook", [False, True])
async def test_offered_and_replace_use_the_native_snapshot(by_hook: bool) -> None:
    policy = zmux.RecordPolicy(by_label={"bulk": "sealed"})
    programs: dict[zmux.CarrierKind | str | None, str] = {None: PAD}
    budget = zmux.shaping.ShapingBudget.lightweight()
    memory = zmux.MemoryBudget(None)
    clock = zmux.ClockDomain()

    def before_active(_: zmux.ActivePoint) -> None:
        pass

    offer = zmux.Config(
        runtime=zmux.RuntimeConfig(protocols=("offered",), clock_domain=clock),
        shaping=zmux.ShapingConfig(by_carrier=programs, budget=budget),
        security=zmux.SecurityConfig(record_policy=policy),
        hooks=zmux.Hooks(before_active=before_active),
    )
    seen: list[tuple[zmux.Config, zmux.Config]] = []

    def select(request: zmux.SessionRequest) -> zmux.Config:
        shown = request.offered
        assert shown is not None and shown is not offer
        updated = shown.replace(max_incoming_streams=512)
        seen.append((shown, updated))
        return updated

    hook = (lambda _: offer) if by_hook else None
    listener = zmux.Listener(
        config=zmux.Config(runtime=zmux.RuntimeConfig(clock_domain=clock))
        if by_hook
        else offer,
        listener_config=zmux.ListenerConfig(
            memory_budget=memory, offer_config=hook, session_config=select
        ),
    )
    programs.clear()
    assert isinstance(policy.by_label, dict)
    policy.by_label.clear()
    async with asyncio.timeout(WATCHDOG), listener:
        addr = await listener.serve_tcp(LOOPBACK, 0)
        for _ in range(2):
            async with (
                await dial(addr, PROTOCOLS) as client,
                await listener.accept() as peer,
            ):
                assert client.info.protocol == peer.info.protocol == "offered"
    assert len(seen) == 2
    for pair in seen:
        for config in pair:
            assert config.shaping.by_carrier == {None: PAD}
            assert config.security.record_policy == zmux.RecordPolicy(
                by_label={"bulk": "sealed"}
            )
            assert config.shaping.budget is budget
            assert config.memory_budget is None
            assert config.runtime.clock_domain is clock
            assert config.hooks.before_active is before_active


async def test_a_session_may_raise_what_the_request_shows_as_offered() -> None:
    def select(request: zmux.SessionRequest) -> zmux.Config:
        assert request.offered == zmux.Config()
        return request.offered.replace(max_incoming_streams=512)

    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(session_config=select) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        async with await dial(addr), await listener.accept():
            pass


async def test_a_session_configuration_that_changes_the_offer_refuses_the_session() -> (
    None
):
    abandoned: asyncio.Queue[tuple[zmux.CarrierIdentity, zmux.AbandonReason]] = (
        asyncio.Queue()
    )
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            offer_config=lambda _: OFFERED,
            session_config=lambda _: zmux.Config(
                runtime=zmux.RuntimeConfig(protocols=("other",))
            ),
            on_abandon=lambda c, why: abandoned.put_nowait((c, why)),
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        # The parameters had gone out: the session ends behind them.
        await close_of(dial(addr, PROTOCOLS))
        carrier, why = await abandoned.get()
        assert why is zmux.AbandonReason.REJECTED
        assert carrier.info.peer is not None
        await until(listener, lambda: listener.stats().rejected == 1)
        assert listener.stats().sessions == 0


# ---- failing hooks ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("reason", "error"),
    [(b"bytes", TypeError), (None, TypeError), ("\ud800", UnicodeEncodeError)],
)
def test_refusal_error_requires_utf8_text(
    reason: object, error: type[Exception]
) -> None:
    with pytest.raises(error):
        zmux.RefusalError(42, reason=cast(str, reason))


async def test_native_reports_a_refusal_it_cannot_convert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = reports(monkeypatch)
    abandoned: asyncio.Queue[zmux.AbandonReason] = asyncio.Queue()
    failure = zmux.RefusalError(42, reason="valid at construction")
    failure.reason = "\ud800"

    def select(_: zmux.SessionRequest) -> None:
        raise failure

    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            session_config=select, on_abandon=lambda _, why: abandoned.put_nowait(why)
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        closed = await close_of(dial(addr))
        assert isinstance(closed, zmux.TransportClosedError)
        assert closed.code == 1
        assert await abandoned.get() is zmux.AbandonReason.HOST_FAILED
    (reported,) = seen
    assert isinstance(reported, ValueError)
    assert "RefusalError" in str(reported)
    assert isinstance(reported.__cause__, UnicodeEncodeError)


async def test_an_offer_that_raises_closes_the_carrier_without_a_byte(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = reports(monkeypatch)
    asked: list[zmux.SessionRequest] = []

    def offer(_: zmux.OfferRequest) -> zmux.Config:
        raise RuntimeError("offer failed")

    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(offer_config=offer, session_config=asked.append) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        with pytest.raises(zmux.ZmuxError):
            await dial(addr)
        await until(listener, lambda: listener.stats().rejected == 1)
    assert [str(e) for e in seen] == ["offer failed"]
    assert asked == []


async def test_an_offer_that_returns_a_wrong_value_is_reported_and_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = reports(monkeypatch)
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(offer_config=lambda _: "not a Config") as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        with pytest.raises(zmux.ZmuxError):
            await dial(addr)
        await until(listener, lambda: listener.stats().rejected == 1)
    assert len(seen) == 1 and isinstance(
        seen[0], AttributeError | TypeError | ValueError
    )


@pytest.mark.parametrize("returns", ["raise", "wrong value"])
async def test_a_session_hook_that_fails_closes_with_internal_error(
    monkeypatch: pytest.MonkeyPatch, returns: str
) -> None:
    seen = reports(monkeypatch)

    async def select(_: zmux.SessionRequest) -> zmux.Config | None:
        if returns == "raise":
            raise RuntimeError("select failed")
        return "not a Config"  # type: ignore[return-value]

    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(session_config=select) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        closed = await close_of(dial(addr))
        assert isinstance(closed, zmux.TransportClosedError)
        assert closed.code == 1 and "INTERNAL_ERROR" in str(closed)
        await until(listener, lambda: listener.stats().rejected == 1)
    assert len(seen) == 1
    if returns == "raise":
        assert str(seen[0]) == "select failed"


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        (zmux.RefusalError(42, reason="容量已满"), zmux.AbandonReason.HOST_REFUSED),
        (zmux.VerifyRejectedError("no"), zmux.AbandonReason.HOST_REFUSED),
        (zmux.VerifyUnavailableError("later"), zmux.AbandonReason.HOST_REFUSED),
        (RuntimeError("select failed"), zmux.AbandonReason.HOST_FAILED),
    ],
)
async def test_a_session_configuration_refuses_as_the_kind_of_its_exception(
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
    reason: zmux.AbandonReason,
) -> None:
    seen = reports(monkeypatch)
    abandoned: asyncio.Queue[zmux.AbandonReason] = asyncio.Queue()

    def select(_: zmux.SessionRequest) -> None:
        raise failure

    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            session_config=select, on_abandon=lambda _, why: abandoned.put_nowait(why)
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        closed = await close_of(dial(addr))
        if isinstance(failure, zmux.RefusalError):
            assert isinstance(closed, zmux.ApplicationClosedError)
            assert (closed.code, closed.reason) == (42, "容量已满".encode())
        else:
            assert isinstance(closed, zmux.TransportClosedError)
            failed = reason is zmux.AbandonReason.HOST_FAILED
            want = "INTERNAL_ERROR" if failed else "CONNECTION_REFUSED"
            assert want in str(closed)
        assert await abandoned.get() is reason
        assert listener.stats().rejected == 1
    failed = reason is zmux.AbandonReason.HOST_FAILED
    assert seen == ([failure] if failed else [])


async def test_an_application_refusal_needs_no_offered_parameters() -> None:
    offered: list[zmux.Config | None] = []

    def select(request: zmux.SessionRequest) -> None:
        offered.append(request.offered)
        raise zmux.RefusalError(42, reason="full")

    budget = zmux.MemoryBudget(64 << 10)
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(session_config=select, memory_budget=budget) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        closed = await close_of(dial(addr))
        assert isinstance(closed, zmux.ApplicationClosedError) and closed.remote
        assert (closed.code, closed.reason) == (42, b"full")
        await until(listener, lambda: listener.stats().rejected == 1)
    assert offered == [None]


def test_the_hooks_that_do_not_await_refuse_a_coroutine_function() -> None:
    async def offer(_: zmux.OfferRequest) -> None: ...

    async def abandon(*_: object) -> None: ...

    with pytest.raises(TypeError):
        listener_with(offer_config=offer)
    with pytest.raises(TypeError):
        listener_with(on_abandon=abandon)
    with pytest.raises(TypeError):
        listener_with(offer_config=3)


# ---- a join selects no session ----------------------------------------------------


async def test_a_join_is_offered_parameters_but_never_selects_a_session() -> None:
    offers: list[zmux.OfferRequest] = []
    sessions: list[zmux.SessionRequest] = []
    config = zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=4,
            pipe_auth=zmux.PipeAuth(psk=b"k" * 32, end_to_end=True),
        )
    )
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            config=config,
            listener_config=zmux.ListenerConfig(
                offer_config=lambda r: offers.append(r),
                session_config=lambda r: sessions.append(r),
            ),
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        async with await dial(addr, config) as client, await listener.accept():
            await client.add_pipe(await zmux.dial_tcp(*addr))
            await until(listener, lambda: listener.stats().joins == 1)
    # The offer is made before a carrier is classified, so the join's carrier
    # saw it too; the session was selected once.
    assert len(offers) == 2 and len(sessions) == 1


# ---- on_abandon -------------------------------------------------------------------


async def test_drain_after_offer_skips_selection_and_abandons_once() -> None:
    offers: list[zmux.OfferRequest] = []
    selections: list[zmux.SessionRequest] = []
    abandoned: asyncio.Queue[tuple[zmux.CarrierIdentity, zmux.AbandonReason]] = (
        asyncio.Queue()
    )
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            offer_config=offers.append,
            session_config=selections.append,
            on_abandon=lambda c, why: abandoned.put_nowait((c, why)),
        ) as listener,
        asyncio.TaskGroup() as tasks,
    ):
        carrier, end = zmux.adapter.pipe_pair()
        peer = ScriptedPeer(end)

        async def handle() -> None:
            with pytest.raises(zmux.ConnectError):
                await listener.handle_pipe(carrier)

        tasks.create_task(handle())
        try:
            await peer.record()
            assert len(offers) == 1 and not selections
            listener.drain(b"maintenance")
            await peer.send(transport_parameters())
            _, why = await abandoned.get()
            assert why is zmux.AbandonReason.REFUSED
        finally:
            await end.write(b"")
    assert len(offers) == 1 and not selections and abandoned.empty()


async def test_drain_does_not_call_setup_hooks_when_admission_denies() -> None:
    calls: list[object] = []
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            admission=zmux.Admission(lambda *_: zmux.AdmissionVerdict.CLOSE),
            offer_config=calls.append,
            session_config=calls.append,
            on_abandon=lambda *args: calls.append(args),
        ) as listener,
    ):
        listener.drain(b"maintenance")
        carrier, end = zmux.adapter.pipe_pair()
        try:
            with pytest.raises(zmux.ConnectError):
                await listener.handle_pipe(carrier)
            assert await end.read() == b""
        finally:
            await end.write(b"")
    assert calls == []


async def test_drained_listener_offers_under_memory_pressure() -> None:
    offers: list[zmux.OfferRequest] = []
    selections: list[zmux.SessionRequest] = []
    abandoned: asyncio.Queue[zmux.AbandonReason] = asyncio.Queue()

    def offer(request: zmux.OfferRequest) -> zmux.Config:
        offers.append(request)
        return zmux.Config(max_incoming_streams=7)

    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            memory_budget=zmux.MemoryBudget(256 << 10),
            offer_config=offer,
            session_config=selections.append,
            on_abandon=lambda _, why: abandoned.put_nowait(why),
        ) as listener,
    ):
        listener.drain(b"maintenance")
        addr = await listener.serve_tcp(LOOPBACK, 0)
        refused = await close_of(dial(addr))
        assert isinstance(refused, zmux.ConnectionRefusedError)
        assert refused.remote and refused.reason == b"maintenance"
        assert await abandoned.get() is zmux.AbandonReason.REFUSED
    assert len(offers) == 1 and not selections and abandoned.empty()


async def test_on_abandon_tells_a_session_the_accept_queue_refused() -> None:
    abandoned: asyncio.Queue[tuple[zmux.CarrierIdentity, zmux.AbandonReason]] = (
        asyncio.Queue()
    )
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener(
            listener_config=zmux.ListenerConfig(
                max_unaccepted=0,
                admission=zmux.Admission(
                    lambda *_: zmux.AdmissionVerdict.accept(value="entry")
                ),
                on_abandon=lambda c, why: abandoned.put_nowait((c, why)),
            )
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        closed = await close_of(dial(addr))
        assert isinstance(closed, zmux.ConnectionRefusedError)
        carrier, why = await abandoned.get()
        assert why is zmux.AbandonReason.REFUSED
        assert carrier.entry == "entry" and carrier.admitted == "entry"
        assert abandoned.empty()


@pytest.mark.parametrize("shutdown", [False, True])
async def test_on_abandon_tells_a_session_still_queued_when_the_listener_closes(
    shutdown: bool,
) -> None:
    abandoned: asyncio.Queue[tuple[zmux.CarrierIdentity, zmux.AbandonReason]] = (
        asyncio.Queue()
    )
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            on_abandon=lambda c, why: abandoned.put_nowait((c, why)),
            session_config=lambda _: None,
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        async with await dial(addr) as client:
            await until(listener, lambda: listener.stats().sessions == 1)
            assert abandoned.empty()
            if shutdown:
                await listener.shutdown(reason=b"maintenance")
            else:
                listener.close()
            carrier, why = await abandoned.get()
            assert why is zmux.AbandonReason.REFUSED
            assert carrier.info.peer is not None
            refused = await client.wait_closed()
            if shutdown:
                assert isinstance(refused, zmux.ConnectionRefusedError)
                assert refused.remote and refused.reason == b"maintenance"
    assert abandoned.empty()


async def test_on_abandon_is_not_told_of_an_accepted_session() -> None:
    abandoned: list[object] = []
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(on_abandon=lambda *a: abandoned.append(a)) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        async with await dial(addr), await listener.accept():
            pass
    assert abandoned == []


async def test_an_exception_of_on_abandon_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = reports(monkeypatch)
    raised = asyncio.Event()

    def abandon(*_: object) -> None:
        raised.set()
        raise RuntimeError("abandon failed")

    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(max_unaccepted=0, on_abandon=abandon) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        await close_of(dial(addr))
        await raised.wait()
        await until(listener, lambda: listener.stats().refused == 1)
    assert [str(e) for e in seen] == ["abandon failed"]


# ---- the hooks may close the listener ---------------------------------------------


@pytest.mark.parametrize("hook", ["offer_config", "session_config", "on_abandon"])
async def test_a_hook_may_close_the_listener(hook: str) -> None:
    called = asyncio.Event()
    listener: zmux.Listener

    def closing(*_: object) -> None:
        listener.close()
        called.set()

    hooks: dict[str, object] = {hook: closing}
    if hook == "on_abandon":
        hooks["max_unaccepted"] = 0
    async with asyncio.timeout(WATCHDOG):
        listener = listener_with(**hooks)
        addr = await listener.serve_tcp(LOOPBACK, 0)
        try:
            client = await dial(addr)
        except zmux.ZmuxError:
            pass  # the offer closed it before a byte
        else:
            await client.wait_closed()
        await called.wait()
        # Closed from inside the hook: the listener answers, and ends.
        with pytest.raises(zmux.ListenerClosedError):
            await listener.accept()


async def test_a_session_hook_that_closes_the_listener_ends_the_session_without_an_error() -> (
    None
):
    async with asyncio.timeout(WATCHDOG):
        listener: zmux.Listener

        async def closing(_: zmux.SessionRequest) -> None:
            listener.close()

        listener = listener_with(session_config=closing)
        addr = await listener.serve_tcp(LOOPBACK, 0)
        closed = await close_of(dial(addr))
        assert isinstance(closed, zmux.SessionClosedError)
        assert not isinstance(closed, zmux.TransportClosedError) or closed.code == 0


# ---- the secure handshake ---------------------------------------------------------


class Gate:
    """A gate of one Handle; `commit` returns what the session's `admitted` is."""

    def __init__(self, commit: object = "client") -> None:
        self.result = commit

    def resolve(self, handle: bytes, source: object) -> zmux.Resolution:
        assert handle == HANDLE
        return zmux.Resolution(PSK)

    def credential(self, *_: object) -> None:
        return None

    def commit(self, handle: bytes, peer: zmux.Peer, source: object) -> object:
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


class Trusting:
    async def verify(self, request: zmux.VerifyInput) -> zmux.VerifyVerdict:
        return zmux.VerifyVerdict(zmux.Principal("static_key", request.peer_static))


@pytest.mark.parametrize("profile", [1, 4])
@pytest.mark.parametrize("denied", [False, True])
async def test_secure_drain_abandons_only_committed_sessions(
    profile: int, denied: bool
) -> None:
    class Denying:
        def verify(self, _: zmux.VerifyInput) -> zmux.VerifyVerdict:
            raise zmux.VerifyRejectedError("denied")

    offers: list[zmux.OfferRequest] = []
    selections: list[zmux.SessionRequest] = []
    rejected: asyncio.Queue[zmux.RejectInfo] = asyncio.Queue()
    abandoned: asyncio.Queue[tuple[zmux.CarrierIdentity, zmux.AbandonReason]] = (
        asyncio.Queue()
    )

    def on_reject(info: zmux.RejectInfo) -> zmux.RejectAction:
        rejected.put_nowait(info)
        return zmux.RejectAction.CLOSE

    admitted = object()
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            secure_server=zmux.SecureServer(
                Gate(admitted),
                NODE,
                accepted_profiles=[profile],
                client_verifier=Denying() if denied else None,
            ),
            offer_config=offers.append,
            session_config=selections.append,
            on_reject=on_reject,
            on_abandon=lambda c, why: abandoned.put_nowait((c, why)),
        ) as listener,
    ):
        listener.drain(b"maintenance")
        addr = await listener.serve_tcp(LOOPBACK, 0)
        pipe, _ = await zmux.establish(
            await zmux.dial_tcp(*addr),
            verifier=Trusting(),
            allowed_profiles=[profile],
            handle=HANDLE if profile == 1 else b"",
            psk=PSK if profile == 1 else b"",
        )
        if denied:
            try:
                closed = await close_of(zmux.Session.start(pipe, role=zmux.Role.CLIENT))
            except zmux.ConnectError:
                pass
            else:
                assert not isinstance(closed, zmux.ConnectionRefusedError)
            assert (await rejected.get()).reason == "credentials_failed"
        else:
            refused = await close_of(zmux.Session.start(pipe, role=zmux.Role.CLIENT))
            assert isinstance(refused, zmux.ConnectionRefusedError)
            assert refused.remote and refused.reason == b"maintenance"
            carrier, why = await abandoned.get()
            assert carrier.admitted is admitted and why is zmux.AbandonReason.REFUSED
    assert len(offers) == (1 if profile == 1 else 0)
    assert not selections and abandoned.empty() and rejected.empty()


async def establish_and_connect(addr: tuple[str, int]) -> zmux.Session:
    pipe, _ = await zmux.establish(
        await zmux.dial_tcp(*addr), verifier=Trusting(), handle=HANDLE, psk=PSK
    )
    return await zmux.Session.start(pipe, role=zmux.Role.CLIENT)


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (zmux.RefusalError(42, reason="full"), "refused"),
        (zmux.VerifyRejectedError("no"), "rejected"),
        (RuntimeError("commit failed"), "internal"),
    ],
)
async def test_a_gate_that_raises_closes_as_the_kind_of_its_exception(
    monkeypatch: pytest.MonkeyPatch, failure: Exception, expected: str
) -> None:
    seen = reports(monkeypatch)
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            secure_server=zmux.SecureServer(Gate(failure), NODE),
            offer_config=lambda _: OFFERED,
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        closed = await close_of(establish_and_connect(addr))
        assert isinstance(closed, zmux.SessionClosedError)
        if expected == "refused":
            assert isinstance(closed, zmux.ApplicationClosedError) and closed.code == 42
        elif expected == "internal":
            assert closed.code == 1 and "INTERNAL_ERROR" in str(closed)
        else:
            assert closed.code != 1 and closed.code != 42
        await until(listener, lambda: listener.stats().rejected == 1)
    assert [str(e) for e in seen] == (
        ["commit failed"] if expected == "internal" else []
    )


async def test_a_gate_committed_session_is_told_to_the_hooks_once() -> None:
    sessions: list[zmux.SessionRequest] = []
    offers: list[zmux.OfferRequest] = []
    async with (
        asyncio.timeout(WATCHDOG),
        listener_with(
            secure_server=zmux.SecureServer(Gate("who"), NODE),
            offer_config=lambda r: offers.append(r),
            session_config=lambda r: sessions.append(r),
        ) as listener,
    ):
        addr = await listener.serve_tcp(LOOPBACK, 0)
        async with await establish_and_connect(addr), await listener.accept() as peer:
            assert peer.admitted == "who"
    (offer,), (request,) = offers, sessions
    assert offer.layer is not None and offer.layer.handle == HANDLE
    assert offer.carrier.admitted is None
    assert request.carrier.admitted == "who"
    assert request.offered == zmux.Config()


# ---- the setup bounds -------------------------------------------------------------


def test_the_setup_bounds_are_limits_of_the_listener() -> None:
    limits = zmux.ListenerLimits()
    assert limits.handshake_timeout == 10
    assert limits.pending_join_timeout == zmux.DEFAULT_JOIN_TIMEOUT
    assert zmux.MAX_JOIN_TIMEOUT == 60
    assert not hasattr(zmux.ListenerConfig(), "handshake_timeout")


async def test_the_bounds_change_at_run_time_and_are_checked() -> None:
    async with listener_with() as listener:
        assert listener.limits.handshake_timeout == 10
        listener.limits = zmux.ListenerLimits(
            handshake_timeout=None, pending_join_timeout=30
        )
        now = listener.limits
        assert (now.handshake_timeout, now.pending_join_timeout) == (None, 30)
        for bad in (0, zmux.MAX_JOIN_TIMEOUT + 1):
            with pytest.raises(ValueError):
                listener.limits = zmux.ListenerLimits(pending_join_timeout=bad)
        with pytest.raises(ValueError):
            listener.limits = zmux.ListenerLimits(handshake_timeout=-1)
        assert listener.limits.pending_join_timeout == 30
