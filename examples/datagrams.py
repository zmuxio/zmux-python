"""Send a live reading without a stream."""

import asyncio

import zmux


async def main() -> None:
    config = zmux.Config(enable_datagrams=True)
    async with asyncio.timeout(10), zmux.Listener(config=config) as listener:
        address = await listener.serve_tcp("localhost", 0)
        pipe = await zmux.dial_tcp(*address)
        async with (
            await zmux.Session.start(
                pipe, role=zmux.Role.CLIENT, config=config
            ) as client,
            await listener.accept() as server,
        ):
            client.try_send_datagram(b"temperature=21")
            print((await server.receive_datagram()).decode())


if __name__ == "__main__":
    asyncio.run(main())
