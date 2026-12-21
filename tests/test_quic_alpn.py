import asyncio
from contextlib import AsyncExitStack

import pytest
import zmux
from support import LOOPBACK, WATCHDOG


def test_next_protos() -> None:
    assert zmux.next_protos() == ["qmux-02", "qmux-01"]
    assert zmux.next_protos("qmux-02.chat") == ["qmux-02.chat", "qmux-01.chat"]
    assert zmux.next_protos("custom") == ["custom"]


async def test_quic_accepts_host_alpn() -> None:
    pytest.importorskip("cryptography")
    from certs import self_signed

    cert, key = self_signed()
    alpn = ["h3"]
    server_tls = zmux.TlsConfig(cert=cert, key=key, alpn=alpn)
    client_tls = zmux.TlsConfig(ca=cert, alpn=alpn)
    async with (
        asyncio.timeout(WATCHDOG),
        zmux.Listener() as listener,
        AsyncExitStack() as sessions,
    ):
        address = await listener.serve_quic(LOOPBACK, 0, tls=server_tls)
        connection = await zmux.QuicClient(client_tls).dial(*address)
        sessions.callback(connection.close)
        pipe = await connection.open_pipe(zmux.OpenRequest())
        client = await sessions.enter_async_context(
            await zmux.Session.start(pipe, role=zmux.Role.CLIENT)
        )
        await sessions.enter_async_context(await listener.accept())
        await client.observation.ping()
