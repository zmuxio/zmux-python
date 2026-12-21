"""Standalone TLS bootstrap for the carrier interoperability matrix."""

from __future__ import annotations

import asyncio
import sys

import zmux
from support import LOOPBACK

PAYLOAD = b"zmux-release"


async def exchange(session: zmux.Session, *, client: bool) -> None:
    if client:
        send, recv = await session.open_bi(info=b"echo")
        await send.write(PAYLOAD)
        await send.finish()
    else:
        send, recv = await session.accept_bi()
    actual = await recv.read_to_end(len(PAYLOAD))
    if actual != PAYLOAD:
        raise ValueError(f"unexpected TLS bootstrap payload: {actual!r}")
    if session.info.tls is None or [pipe.id for pipe in session.pipes()] != [0]:
        raise ValueError("expected one TLS bootstrap pipe")
    if not client:
        await send.write(actual)
        # The client can close the session as soon as it reads the FIN.
        await send.flush()
        await send.finish()


async def main(args: list[str]) -> None:
    role, port, cert, key = args
    async with asyncio.timeout(20):
        if role == "server":
            tls = zmux.TlsConfig(cert=cert, key=key)
            async with zmux.Listener() as listener:
                _, bound = await listener.serve_tls(LOOPBACK, int(port), tls=tls)
                print("READY", bound, flush=True)
                async with await listener.accept() as session:
                    await exchange(session, client=False)
                    print("PASS server", flush=True)
                    control = asyncio.StreamReader()
                    transport, _ = await asyncio.get_running_loop().connect_read_pipe(
                        lambda: asyncio.StreamReaderProtocol(control), sys.stdin.buffer
                    )
                    try:
                        if not await control.readline():
                            raise EOFError("missing client completion signal")
                    finally:
                        transport.close()
        elif role == "client":
            tls = zmux.TlsConfig(ca=cert)
            pipe = await zmux.dial_tls(LOOPBACK, int(port), tls=tls)
            async with await zmux.Session.start(pipe, role=zmux.Role.CLIENT) as session:
                await exchange(session, client=True)
                print("PASS client", flush=True)
        else:
            raise ValueError(f"unknown TLS bootstrap role: {role}")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
