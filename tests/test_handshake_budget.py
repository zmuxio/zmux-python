"""The budget of the secure handshake, apart from every session's, and a
configuration's own `shaping_budget`."""

from __future__ import annotations

import hashlib

import pytest
import zmux
from support import session_pair

NODE = zmux.StaticKey.from_scalar(hashlib.sha256(b"node").digest())


class Gate:
    def resolve(self, handle: bytes, source: object) -> zmux.Resolution:
        raise AssertionError("never asked")

    def credential(self, *_: object) -> None:
        return None

    def commit(self, handle: bytes, peer: zmux.Peer, source: object) -> object:
        raise AssertionError("never asked")


def test_the_handshake_budget_must_fit_its_limits() -> None:
    light = zmux.shaping.ShapingBudget.lightweight()
    gated = zmux.shaping.ShapingBudget(
        accounts=light.accounts,
        charges=light.charges,
        defaults=light.defaults,
        required_gate_wait=1.0,
    )
    tight = zmux.shaping.ShapingLimits(max_added_delay=0.01)
    zmux.SecureServer(Gate(), NODE, shaping_budget=light, shaping_limits=tight)
    with pytest.raises(ValueError, match="gate wait"):
        zmux.SecureServer(Gate(), NODE, shaping_budget=gated, shaping_limits=tight)


async def test_a_client_budget_of_its_own_excludes_the_sessions() -> None:
    pipe, _ = zmux.adapter.pipe_pair()
    with pytest.raises(ValueError, match="exclude each other"):
        await zmux.establish(
            pipe,
            config=zmux.Config(),
            shaping_budget=zmux.shaping.ShapingBudget.lightweight(),
        )


async def test_a_budget_alone_in_a_configuration_is_not_dropped() -> None:
    budget = zmux.shaping.ShapingBudget.lightweight()
    marked = zmux.shaping.ShapingBudget(
        accounts=budget.accounts,
        charges=budget.charges,
        defaults=budget.defaults,
        max_added_delay=0.123,
    )
    assert marked != budget
    async with session_pair(zmux.Config(shaping=zmux.ShapingConfig(budget=marked))) as (
        client,
        server,
    ):
        assert client.shaping.budget == marked
        assert server.shaping.budget == marked
