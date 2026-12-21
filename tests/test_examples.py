"""Exercise the standalone examples and the README against the installed package."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "name", ["datagrams", "multipath", "quic", "relay", "shutdown", "tls", "websocket"]
)
def test_example(name: str) -> None:
    if name in {"quic", "tls"}:
        pytest.importorskip("cryptography")
    subprocess.run(
        [sys.executable, str(ROOT / "examples" / f"{name}.py")], check=True, timeout=20
    )


@pytest.mark.parametrize("multipath", [False, True])
def test_readme(multipath: bool) -> None:
    server, client, config, join = re.findall(
        r"```python\n(.*?)```", (ROOT / "README.md").read_text(), re.S
    )
    if multipath:
        import secrets

        config = config.replace(
            "secrets.token_bytes(32)", repr(secrets.token_bytes(32))
        )
        server = config + server.replace("Listener()", "Listener(config=config)")
        client = config + client.replace(
            "role=zmux.Role.CLIENT", "role=zmux.Role.CLIENT, config=config"
        )
        client = client.replace(
            "        send, recv",
            "        " + "\n        ".join(join.splitlines()) + "\n        send, recv",
        )
        client = client.replace("host, port", '"localhost", 7070')
    server = (
        server.replace("await listener.serve_tcp", "_, port = await listener.serve_tcp")
        .replace("7070", "0")
        .replace('print("ready"', "print(port")
    )
    with subprocess.Popen(
        [sys.executable, "-c", server], stdout=subprocess.PIPE, text=True
    ) as process:
        try:
            assert process.stdout
            port = int(process.stdout.readline())
            assert (
                subprocess.check_output(
                    [sys.executable, "-c", client.replace("7070", str(port))],
                    text=True,
                    timeout=15,
                )
                == "hello from zmux\n"
            )
            assert process.wait(timeout=15) == 0
        finally:
            if process.poll() is None:
                process.kill()
