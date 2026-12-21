# zmux for Python

[![CI](https://github.com/zmuxio/zmux-python/actions/workflows/ci.yml/badge.svg)](https://github.com/zmuxio/zmux-python/actions/workflows/ci.yml) [![PyPI](https://img.shields.io/pypi/v/zmuxio.svg)](https://pypi.org/project/zmuxio/) [![Python versions](https://img.shields.io/pypi/pyversions/zmuxio.svg)](https://pypi.org/project/zmuxio/) [![License](https://img.shields.io/pypi/l/zmuxio.svg)](LICENSE)

**Run many streams over one connection and keep them alive when the network changes.**

- **Share a connection.** Give a shell, a file transfer and a log feed independent streams with their own flow control.
- **Use what you have.** Carry the same streams over TCP, TLS, WebSocket, HTTP or QUIC.
- **Keep streams alive.** Two zmux peers can share traffic across authenticated connections and carry on if one fails.
- **Pick up after an outage.** With resume enabled on both zmux peers, reconnect and authenticate before the timeout to continue the same session.
- **Send live updates.** Use datagrams alongside streams when a fresh reading matters more than a missed one.
- **Talk to QMux peers.** A plain QMux draft-02 peer sees a single connection with standard QMux streams.

[Install](#install) · [Try the TCP echo](#tcp-echo-in-two-terminals) · [Find an example](#what-can-you-build)

```mermaid
flowchart LR
    A[Shell] <--> C[Client session]
    B[File transfer] <--> C
    C <-->|TLS| S[Server session]
    C <-->|WebSocket| S
    S <--> D[Shell handler]
    S <--> E[File handler]
```

Both streams can use either connection. Your code keeps the same stream
handles when traffic moves between them.

## Install

Install `zmuxio` in your virtual environment. In Python, import `zmux`.

```sh
python -m pip install zmuxio
```

Use `asyncio` tasks for concurrent requests. The extension handles
network I/O while your coroutines await results on the event loop.

## TCP echo in two terminals

You can pair this Python example with the TCP echo example in Go, Rust or Java.

The server handles one request on `localhost:7070`. Run both commands from
the same directory, starting the server first.

### Server

Save as `server.py` and run `python server.py`. Wait for `ready`.

```python
import asyncio

import zmux


async def main():
    async with zmux.Listener() as listener:
        await listener.serve_tcp("localhost", 7070)
        print("ready", flush=True)
        async with await listener.accept() as session:
            send, recv = await session.accept_bi()
            await send.write(await recv.read_to_end(4096))
            await send.finish()
            await session.wait_closed()


asyncio.run(main())
```

The server reads a small request, sends it back and waits for the
client to close the session. The read limit here is 4 KiB.

### Client

Save as `client.py` and run `python client.py`.

```python
import asyncio

import zmux


async def main():
    pipe = await zmux.dial_tcp("localhost", 7070)
    async with await zmux.Session.start(pipe, role=zmux.Role.CLIENT) as session:
        send, recv = await session.open_bi()
        await send.write(b"hello from zmux\n")
        await send.finish()
        print((await recv.read_to_end(4096)).decode(), end="")


asyncio.run(main())
```

You should see `hello from zmux`. The server reads until the end of the
request, so finish sending before you await the reply. Leaving the
`async with` block closes the session.

For connections beyond your machine, try [TLS](examples/tls.py).

## What can you build?

Run each example as a script, for example `python examples/relay.py`.
Each starts both peers. For TLS and QUIC, install `cryptography` to
generate a temporary certificate. The client trusts that certificate only.

| I want to… | Start here |
|---|---|
| Send the latest sensor reading | [Datagrams](examples/datagrams.py) |
| Continue a transfer after one link fails and resume after losing both | [Multipath](examples/multipath.py) |
| Protect a connection | [TLS echo](examples/tls.py) |
| Use an existing WebSocket endpoint | [WebSocket echo](examples/websocket.py) |
| Use QUIC as the transport | [QUIC echo](examples/quic.py) |
| Forward a stream to another service | [Bidirectional relay](examples/relay.py) |
| Let requests finish before closing | [Graceful shutdown](examples/shutdown.py) |

## Advanced multipath example

Suppose a log feed needs to keep going when a connection drops.
Attach a second connection to the same session. Each of these
connections is called a pipe.

Use the same random 32-byte `key` on both peers. The configuration
below assumes you've verified the first connection end to end.

```python
import secrets
import zmux

key = secrets.token_bytes(32)
config = zmux.Config(
    multipath=zmux.MultipathConfig(
        steady_attachments=2,
        pipe_auth=zmux.PipeAuth(psk=key, end_to_end=True),
        resume_timeout=30,
    )
)
```

Pass `config` to `zmux.Listener(config=config)` on the server so it
can route incoming pipes. On the client, give `zmux.Session.start`
the same settings with `config=config`.

Inside your coroutine, dial the same listener again and attach the
new pipe to the session you already have.

```python
second = await zmux.dial_tcp(host, port)
await session.add_pipe(second, options=zmux.PipeOptions())
```

If both connections drop, dial and attach a replacement before the
30 seconds expire. The [multipath example](examples/multipath.py) shows how
to keep reading from the original stream.

## When to use zmux

Give each coroutine a stream when commands, logs and file transfers
share a connection. Add a second pipe if they need to survive a
network change.

## When a socket is enough

For one conversation on a stable link, an asyncio reader and writer
may be all you need. Streams on one TCP connection still share delays
when TCP recovers lost packets.
