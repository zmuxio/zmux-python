"""Echo a stream over a WebSocket."""

import asyncio

import zmux


async def main() -> None:
    async with asyncio.timeout(10), zmux.Listener() as listener:
        host, port = await listener.serve_websocket("localhost", 0)
        authority = f"[{host}]" if ":" in host else host
        pipe = await zmux.dial_websocket(f"ws://{authority}:{port}/")

        async with (
            await zmux.Session.start(pipe, role=zmux.Role.CLIENT) as client,
            await listener.accept() as server,
        ):
            request, reply = await client.open_bi()
            await request.write(b"hello")
            await request.finish()
            send, receive = await server.accept_bi()
            await send.write(await receive.read_to_end(1024))
            await send.finish()
            print((await reply.read_to_end(1024)).decode())


if __name__ == "__main__":
    asyncio.run(main())
