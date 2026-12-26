import asyncio
import math

import pytest

import zmux


@pytest.mark.skipif(
    not hasattr(zmux._zmux, "_error_data"),
    reason="the module is built without the test-hooks feature",
)
def test_native_errors_preserve_data_and_cause() -> None:
    transport, reset, timeout, lost, graceful, *_ = zmux._zmux._error_data()
    assert isinstance(transport, zmux.TransportClosedError)
    assert transport.code == 7
    assert transport.frame_type == 8
    assert transport.reason == b"limit exceeded"
    assert transport.details == (("limit", 1 << 40), ("limit", 7))
    assert transport.remote is True
    assert isinstance(reset, zmux.StreamResetError)
    assert reset.code == 42
    assert reset.reliable_size == 1 << 40
    assert isinstance(timeout, zmux.ResumeTimeoutError)
    assert isinstance(timeout.__cause__, zmux.JoinRefusedError)
    assert isinstance(lost, zmux.PipesLostError)
    assert isinstance(lost.__cause__, zmux.PipeAbortedError)
    assert isinstance(graceful, zmux.PipesLostError)
    assert graceful.__cause__ is None


def _redirect(error: BaseException | None) -> None:
    assert isinstance(error, zmux.RedirectError)
    assert error.status == 307
    assert error.location == "https://elsewhere.example/"
    assert error.reason == "not followed"
    assert error.kind == zmux.ErrorKind.REDIRECT


@pytest.mark.skipif(
    not hasattr(zmux._zmux, "_error_data"),
    reason="the module is built without the test-hooks feature",
)
def test_a_carrier_error_is_the_cause() -> None:
    lost, handshake, connect, io, own, ended = zmux._zmux._error_data()[5:]
    assert isinstance(lost, zmux.PipesLostError)
    assert isinstance(lost.__cause__, zmux.PipeError)
    assert "elsewhere" not in f"{lost} {lost.__cause__}"
    _redirect(lost.__cause__.__cause__)
    assert isinstance(handshake, zmux.SessionClosedError)
    _redirect(handshake.__cause__)
    assert isinstance(connect, zmux.ConnectError)
    _redirect(connect.__cause__)
    assert isinstance(io, zmux.PipeError)
    assert isinstance(io.__cause__, BrokenPipeError)
    assert isinstance(own, zmux.PipeError)
    assert isinstance(own.__cause__, ValueError)
    assert isinstance(ended, zmux.PipeError)
    assert ended.__cause__ is None


@pytest.mark.parametrize("direct", [True, False])
async def test_a_refused_redirect_ends_the_session_with_its_location(
    direct: bool,
) -> None:
    location = "http://elsewhere.example/zmux"

    async def redirect(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 307 Temporary Redirect\r\n"
            b"Location: " + location.encode() + b"\r\nContent-Length: 0\r\n\r\n"
        )
        await writer.drain()
        await reader.read()
        writer.close()

    async with asyncio.timeout(30):
        async with await asyncio.start_server(redirect, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            if direct:
                with pytest.raises(zmux.ConnectError) as dial:
                    await zmux.dial_websocket(f"ws://127.0.0.1:{port}/zmux")
                error: BaseException | None = dial.value
            else:
                pipe = await zmux.dial_streaming("127.0.0.1", port)
                with pytest.raises(zmux.ZmuxError) as start:
                    await zmux.Session.start(pipe, role=zmux.Role.CLIENT)
                error = start.value
            while error is not None and not isinstance(error, zmux.RedirectError):
                error = error.__cause__
            assert error is not None
            assert error.status == 307
            assert error.location == location


@pytest.mark.parametrize("field", ["max_idle_timeout", "resume_timeout"])
def test_wire_timeout_rejects_a_float_just_below_one_millisecond(field: str) -> None:
    with pytest.raises(ValueError, match=field):
        value = math.nextafter(0.001, 0.0)
        if field == "max_idle_timeout":
            zmux.Config(timeouts=zmux.Timeouts(max_idle_timeout=value))
        else:
            zmux.Config(multipath=zmux.MultipathConfig(resume_timeout=value))
