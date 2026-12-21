"""Echo a stream over QUIC. Install cryptography to generate the local certificate."""

import asyncio
from _identity import self_signed

import zmux


async def main() -> None:
    async with asyncio.timeout(10), zmux.Listener() as listener:
        cert, key = self_signed()
        identity = zmux.TlsConfig(cert=cert, key=key)
        trust = zmux.TlsConfig(ca=cert)
        address = await listener.serve_quic("localhost", 0, tls=identity)
        endpoint = zmux.QuicClient(trust, bind=(address[0], 0))
        connection = await endpoint.dial(*address, server_name="localhost")
        pipe = await connection.open_pipe(zmux.OpenRequest(private=True))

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
