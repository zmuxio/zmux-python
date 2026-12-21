"""Continue one stream across a failed pipe and a complete outage."""

import asyncio
import secrets

import zmux


async def suspended(session: zmux.Session) -> None:
    async for event in session.events():
        if isinstance(event, zmux.SessionSuspended):
            return
    raise RuntimeError("session closed during failover")


async def main() -> None:
    # Both endpoints are local. Authenticate the first pipe before asserting end_to_end.
    config = zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=2,
            resume_timeout=30,
            pipe_auth=zmux.PipeAuth(psk=secrets.token_bytes(32), end_to_end=True),
        )
    )
    async with asyncio.timeout(10), zmux.Listener(config=config) as listener:
        address = await listener.serve_tcp("localhost", 0)
        pipe = await zmux.dial_tcp(*address)
        async with (
            await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=config
            ) as client,
            await listener.accept() as server,
        ):
            (first,) = client.pipes()
            second = await client.add_pipe(await zmux.dial_tcp(*address))
            send = await client.open_uni()
            await send.write(b"before ")
            receive = await server.accept_uni()
            first.abort()
            await send.write(b"during ")
            prefix = await receive.read_exact(len(b"before during "))
            second.abort()
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(suspended(client))
                tasks.create_task(suspended(server))
            await client.add_pipe(await zmux.dial_tcp(*address))
            await send.write(b"after")
            await send.finish()
            print((prefix + await receive.read_to_end(1024)).decode())


if __name__ == "__main__":
    asyncio.run(main())
