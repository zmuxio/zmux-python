"""A native zmux session starts and exchanges streams directly over TLS."""

import asyncio

import zmux
from support import LOOPBACK, WATCHDOG, Tls
from tls_bootstrap_peer import exchange


async def test_standalone_tls_bootstrap(tls: Tls) -> None:
    server_tls, client_tls = tls
    async with asyncio.timeout(WATCHDOG), zmux.Listener() as listener:
        address = await listener.serve_tls(LOOPBACK, 0, tls=server_tls)

        async def serve() -> None:
            async with await listener.accept() as session:
                await exchange(session, client=False)
                await session.wait_closed()

        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(serve())
            carrier = await zmux.dial_tls(*address, tls=client_tls)
            async with await zmux.Session.start(
                carrier, role=zmux.Role.CLIENT
            ) as session:
                await exchange(session, client=True)
