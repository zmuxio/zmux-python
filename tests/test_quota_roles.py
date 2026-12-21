"""Managed-path check for the quota primary ratio.

The shared quota-roles vectors drive the role evaluation of the core
implementations; this file checks the binding mapping and the managed path:
`set_target` applies the percent and a changed percent rewrites the roles.
"""

from __future__ import annotations

import asyncio

import pytest
import zmux
from support import LOOPBACK, TEST_HOOKS, WATCHDOG, until

pytestmark = pytest.mark.skipif(not TEST_HOOKS, reason="needs the test-hooks build")


def target(revision: int, percent: int) -> zmux.control.SessionTarget:
    quota = zmux.control.MemberQuota(
        "q",
        count=3,
        directions=zmux.Directions.BOTH,
        candidates=(zmux.control.TargetCandidate("x"),),
        primary_percent=percent,
    )
    return zmux.control.SessionTarget(
        revision, groups=(zmux.control.GroupTarget("g", quotas=(quota,)),)
    )


def test_primary_percent_range() -> None:
    assert target(1, 0).groups[0].quotas[0].primary_percent == 0
    assert target(1, 100).groups[0].quotas[0].primary_percent == 100
    for bad in (101, -1):
        with pytest.raises(ValueError):
            target(1, bad)


async def test_roles_follow_percent() -> None:
    cfg = zmux.Config(
        multipath=zmux.MultipathConfig(
            steady_attachments=8,
            pipe_auth=zmux.PipeAuth(psk=bytes(32), end_to_end=True),
        ),
        scheduling=zmux.Scheduling(probation=None),
    )
    async with asyncio.timeout(WATCHDOG), zmux.Listener(config=cfg) as listener:
        address = await listener.serve_tcp(LOOPBACK, 0)

        async def dial(_: zmux.OpenRequest) -> tuple[zmux.PipeIo]:
            return (await zmux.dial_tcp(*address),)

        candidate = zmux.control.Candidate.custom(
            "streaming",
            layout=(zmux.AttachmentSpec(zmux.Directions.BOTH),),
            open=dial,
        ).with_identity("x", cache_key="x")
        controller = zmux.control.SessionController(
            "roles", candidates=[candidate], clock_domain=cfg.runtime.clock_domain
        )
        session, control = await controller.open(target(1, 67), config=cfg)
        peer = await listener.accept()
        assert control is not None
        try:
            async with session:

                def roles() -> tuple[zmux.control.QuotaRoles, ...]:
                    return control.snapshot().roles

                def split(primary: int, standby: int) -> bool:
                    r = roles()
                    return (
                        len(r) == 1
                        and len(r[0].primary) == primary
                        and len(r[0].standby) == standby
                    )

                await until(control, lambda: split(2, 1))
                (r,) = roles()
                assert (r.group, r.quota, r.primary_percent) == ("g", "q", 67)
                assert list(r.primary) == sorted(r.primary)
                members = {m.id for m in control.snapshot().members if m.complete}
                assert set(r.primary) | set(r.standby) == members

                control.set_target(target(2, 34))
                await until(control, lambda: split(1, 2))
                assert roles()[0].primary_percent == 34

                control.set_target(target(3, 0))
                await until(control, lambda: roles() == ())
        finally:
            peer.abort(0)
            controller.close()
            await controller.done()
            await peer.wait_closed()
