"""Forward a request and its reply between two sessions."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import zmux


@asynccontextmanager
async def pair() -> AsyncIterator[tuple[zmux.Session, zmux.Session]]:
    config = zmux.Config()
    async with zmux.Listener(config=config) as listener:
        address = await listener.serve_tcp("localhost", 0)
        pipe = await zmux.dial_tcp(*address)
        async with (
            await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=config
            ) as client,
            await listener.accept() as server,
        ):
            yield client, server


async def main() -> None:
    async with (
        asyncio.timeout(10),
        pair() as (client, inbound),
        pair() as (outbound, server),
    ):
        request, reply = await client.open_bi()
        await request.write(b"relayed")
        await request.finish()
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(
                zmux.helpers.splice(await inbound.accept_bi(), await outbound.open_bi())
            )
            send, receive = await server.accept_bi()
            await send.write(await receive.read_to_end(1024))
            await send.finish()
            print((await reply.read_to_end(1024)).decode())


if __name__ == "__main__":
    asyncio.run(main())
