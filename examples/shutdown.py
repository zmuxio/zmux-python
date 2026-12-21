"""Finish an active request after GOAWAY."""

import asyncio

import zmux


async def main() -> None:
    config = zmux.Config()
    async with asyncio.timeout(10), zmux.Listener(config=config) as listener:
        address = await listener.serve_tcp("localhost", 0)
        pipe = await zmux.dial_tcp(*address)
        async with (
            await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=config
            ) as client,
            await listener.accept() as server,
        ):
            request, reply = await client.open_bi()
            await request.write(b"hello")
            await request.finish()
            send, receive = await server.accept_bi()
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(server.shutdown())
                async for event in client.events():
                    if isinstance(event, zmux.GoAwayReceived):
                        break
                await send.write(await receive.read_to_end(1024))
                await send.finish()
                data = await reply.read_to_end(1024)
            print("drained", data.decode())


if __name__ == "__main__":
    asyncio.run(main())
